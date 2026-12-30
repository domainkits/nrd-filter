package syncer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/domainkits/nrd-filter/pihole/internal/twolayer"
)

// Manifest describes the daily filter file published at the manifest endpoint.
type Manifest struct {
	Version    int      `json:"version"`
	Date       string   `json:"date"`
	WindowDays int      `json:"window_days"`
	Bytes      int64    `json:"bytes"`
	SHA256     string   `json:"sha256"`
	URL        string   `json:"url"`
	MustMatch  []string `json:"must_match,omitempty"`
}

// Snapshot holds the active read-only filter and metadata.
type Snapshot struct {
	Filter   *twolayer.Filter
	Date     string
	BuiltAt  time.Time
	SHA256   string
	LoadedAt time.Time
	Source   string
}

// AgeDays returns whole days elapsed since the filter was built, or -1 if unknown.
func (s *Snapshot) AgeDays(now time.Time) int {
	if s == nil || s.BuiltAt.IsZero() {
		return -1
	}
	d := int(now.UTC().Sub(s.BuiltAt.UTC()) / (24 * time.Hour))
	if d < 0 {
		return 0
	}
	return d
}

// DefaultCanaryDomains are long-established domains that must never appear in a new-domain filter.
var DefaultCanaryDomains = []string{
	"google.com",
	"cloudflare.com",
	"github.com",
	"apple.com",
	"microsoft.com",
	"amazon.com",
	"wikipedia.org",
	"mozilla.org",
	"iana.org",
	"example.com",
}

// Config configures Syncer.
type Config struct {
	ManifestURL        string
	FilterFile         string
	AllowlistFile      string
	InlineAllow        []string
	RefreshInterval    time.Duration
	ExpectedWindowDays int // If > 0, reject manifests/filters whose window_days differs
	CanaryDomains      []string
	IdleReadTimeout    time.Duration // Abort filter download if no bytes arrive for this long (default 30s)
	HTTPClient         *http.Client
}

// Syncer maintains hot-reloaded Snapshot and Allowlist pointers.
type Syncer struct {
	cfg           Config
	client        *http.Client
	idleTimeout   time.Duration
	nowFunc       func() time.Time
	snap          atomic.Pointer[Snapshot]
	allow         *AllowlistStore
	lastFileMtime time.Time
	coldTries     int // list checks since start while no filter is loaded (sync loop only)

	mu                sync.Mutex
	rejectedHashes    map[string]struct{} // sha256 values whose verified payload failed safety/parse checks
	lastFailHash      string
	failStreak        int
	nextDownloadAfter time.Time
	warnedCacheDir    bool
	lastStaleWarnDay  string
}

// New creates a Syncer. Call LoadCachedLocal before starting DNS, then run RunPeriodically in background.
func New(cfg Config) *Syncer {
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = time.Hour
	}
	idle := cfg.IdleReadTimeout
	if idle <= 0 {
		idle = 30 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		// No fixed total timeout here: large filters on slow links (e.g. 300 KB/s) may take >60s.
		// Stalled connections are aborted by ResponseHeaderTimeout + per-Read idle timeout instead.
		tr := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		client = &http.Client{Transport: tr}
	}
	var exactHosts []string
	if h := ExtractPublicHost(cfg.ManifestURL); h != "" {
		exactHosts = append(exactHosts, h)
	}
	return &Syncer{
		cfg:            cfg,
		client:         client,
		idleTimeout:    idle,
		nowFunc:        time.Now,
		allow:          NewAllowlistStore(cfg.AllowlistFile, cfg.InlineAllow, exactHosts),
		rejectedHashes: make(map[string]struct{}),
	}
}

func (s *Syncer) Current() *Snapshot    { return s.snap.Load() }
func (s *Syncer) Allowlist() *Allowlist { return s.allow.Allowlist() }

// Check implements dnsproxy.Checker using the currently loaded local filter.
func (s *Syncer) Check(_ context.Context, regDomain string) (bool, uint16) {
	snap := s.snap.Load()
	if snap == nil {
		return false, 0
	}
	return snap.Filter.Contains(regDomain), snap.Filter.Header.WindowDays
}

// LoadCachedLocal attempts a fast, purely local load of FilterFile at startup before DNS begins.
// Returns nil if a cached filter was loaded, or an error if none exists / is invalid.
func (s *Syncer) LoadCachedLocal() error {
	s.allow.Reload()
	if s.cfg.FilterFile == "" {
		return os.ErrNotExist
	}
	return s.loadLocalFile(s.cfg.FilterFile, "local-cache")
}

// SyncOnce refreshes both allowlist and filter (remote manifest if configured, falling back to local cache).
func (s *Syncer) SyncOnce(ctx context.Context) error {
	s.allow.Reload()

	if before := s.snap.Load(); before != nil {
		defer func() {
			replaced := s.snap.Load() != before
			before = nil // drop the last reference, or the collection below cannot free the old filter
			if replaced {
				debug.FreeOSMemory() // the replaced filter is garbage now; hand its memory back right away
			}
		}()
	}

	if s.cfg.ManifestURL != "" {
		err := s.syncRemote(ctx)
		if err == nil {
			s.warnIfStale()
			return nil
		}
		if cur := s.snap.Load(); cur != nil {
			log.Printf("syncer: remote refresh failed (%v); keeping previous snapshot (%s)", err, cur.Date)
			s.warnIfStale()
			return err
		}
		log.Printf("syncer: remote refresh failed (%v); checking local cache", err)
		if s.cfg.FilterFile != "" {
			if loadErr := s.loadLocalFile(s.cfg.FilterFile, "local-fallback"); loadErr == nil {
				s.warnIfStale()
				return nil
			}
		}
		return err
	}

	if s.cfg.FilterFile != "" {
		err := s.loadLocalFile(s.cfg.FilterFile, "local")
		s.warnIfStale()
		return err
	}
	return errors.New("syncer: neither NRDS_MANIFEST_URL nor NRDS_FILTER_FILE is configured")
}

// RunPeriodically performs an immediate initial sync in the background and then refreshes
// on RefreshInterval (with exponential backoff on failures so daily download quotas are respected).
func (s *Syncer) RunPeriodically(ctx context.Context) {
	allowTicker := time.NewTicker(15 * time.Second)
	defer allowTicker.Stop()

	if err := s.SyncOnce(ctx); err != nil {
		if s.snap.Load() == nil {
			log.Printf("startup warning: no filter loaded yet (%v); running pass-through until next refresh", err)
		} else {
			log.Printf("syncer: initial remote check warning (%v); serving cached filter", err)
		}
	}

	timer := time.NewTimer(s.nextPollDelay())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-allowTicker.C:
			s.allow.Reload()
		case <-timer.C:
			if err := s.SyncOnce(ctx); err != nil {
				log.Printf("syncer: periodic sync error: %v", err)
			}
			timer.Reset(s.nextPollDelay())
		}
	}
}

func (s *Syncer) nextPollDelay() time.Duration {
	s.mu.Lock()
	nextDL := s.nextDownloadAfter
	streak := s.failStreak
	hasRejected := len(s.rejectedHashes) > 0
	s.mu.Unlock()

	now := s.nowFunc()
	// Poll the free manifest at least once per RefreshInterval (1h), while waking up earlier
	// during short initial backoff steps (2m/4m/8m/16m) for fast recovery after brief rollouts.
	if streak > 0 && nextDL.After(now) {
		wait := nextDL.Sub(now)
		if wait < s.cfg.RefreshInterval {
			return wait
		}
		return s.cfg.RefreshInterval
	}
	// No filter loaded yet: look at the list again after 2, 4, 8 and 16 minutes, then once per RefreshInterval.
	if s.snap.Load() == nil && s.cfg.ManifestURL != "" && !hasRejected {
		s.coldTries++
		if wait := s.backoffDelay(s.coldTries); wait < s.cfg.RefreshInterval {
			return wait
		}
	}
	return s.cfg.RefreshInterval
}

// backoffDelay computes an increasing retry delay (2m -> 4m -> 8m -> 16m -> 1h -> 6h for default 1h refresh)
// so persistent failures stay strictly under a 10-downloads/day quota while recovering quickly after brief rollouts.
func (s *Syncer) backoffDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	base := 2 * time.Minute
	if s.cfg.RefreshInterval < base {
		base = s.cfg.RefreshInterval
		if base < time.Second {
			base = time.Second
		}
	}
	if streak >= 6 {
		d := 6 * time.Hour
		if s.cfg.RefreshInterval < 2*time.Minute && d > 32*base {
			return 32 * base
		}
		return d
	}
	if streak == 5 {
		d := time.Hour
		if s.cfg.RefreshInterval < 2*time.Minute && d > 16*base {
			return 16 * base
		}
		return d
	}
	d := base << uint(streak-1)
	if d > time.Hour {
		d = time.Hour
	}
	return d
}

func (s *Syncer) recordDownloadFailure(wantHash string, minDelay time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if wantHash != s.lastFailHash {
		s.lastFailHash = wantHash
		s.failStreak = 0
	}
	s.failStreak++
	delay := s.backoffDelay(s.failStreak)
	if minDelay > delay {
		delay = minDelay
	}
	s.nextDownloadAfter = s.nowFunc().Add(delay)
	return delay
}

func (s *Syncer) clearDownloadBackoff() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastFailHash = ""
	s.failStreak = 0
	s.nextDownloadAfter = time.Time{}
}

func (s *Syncer) syncRemote(ctx context.Context) error {
	manifestCtx, cancelManifest := context.WithTimeout(ctx, 30*time.Second)
	defer cancelManifest()

	req, err := http.NewRequestWithContext(manifestCtx, http.MethodGet, s.cfg.ManifestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "nrds-dns/1.0")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch manifest: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("manifest HTTP %d", resp.StatusCode)
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return fmt.Errorf("decode manifest: %w", err)
	}
	if m.Version != 1 {
		return fmt.Errorf("manifest missing or unsupported version=%d", m.Version)
	}
	if strings.TrimSpace(m.Date) == "" {
		return errors.New("manifest missing date")
	}
	if m.WindowDays <= 0 {
		return fmt.Errorf("manifest missing or invalid window_days=%d", m.WindowDays)
	}
	if m.Bytes <= 0 {
		return fmt.Errorf("manifest missing or invalid bytes=%d", m.Bytes)
	}
	if strings.TrimSpace(m.URL) == "" {
		return errors.New("manifest missing url")
	}
	wantHash := strings.ToLower(strings.TrimSpace(m.SHA256))
	if !isValidSHA256(wantHash) {
		return errors.New("manifest missing or invalid sha256")
	}
	if s.cfg.ExpectedWindowDays > 0 && m.WindowDays != s.cfg.ExpectedWindowDays {
		return fmt.Errorf("manifest window_days=%d does not match requested %d", m.WindowDays, s.cfg.ExpectedWindowDays)
	}

	if cur := s.snap.Load(); cur != nil && cur.SHA256 == wantHash {
		s.clearDownloadBackoff()
		return nil // already up to date
	}

	// Skip re-downloading a sha256 whose verified payload already failed parse/safety validation.
	now := s.nowFunc()
	s.mu.Lock()
	_, previouslyRejected := s.rejectedHashes[wantHash]
	backoffActive := s.lastFailHash == wantHash && now.Before(s.nextDownloadAfter)
	waitLeft := s.nextDownloadAfter.Sub(now)
	s.mu.Unlock()

	if previouslyRejected {
		return fmt.Errorf("skipping previously rejected filter sha256=%s until manifest changes", wantHash[:12])
	}
	if backoffActive {
		return fmt.Errorf("download backoff active for sha256=%s (%s remaining)", wantHash[:12], waitLeft.Round(time.Second))
	}

	// If local cached file already matches manifest SHA-256, validate and load it without downloading.
	if s.cfg.FilterFile != "" {
		if sum, err := fileSHA256(s.cfg.FilterFile); err == nil && sum == wantHash {
			raw, err := os.ReadFile(s.cfg.FilterFile)
			if err != nil {
				return err
			}
			if err := s.activateBytes(raw, m.Date, sum, "cache:"+s.cfg.FilterFile, m.MustMatch); err != nil {
				s.markRejected(wantHash)
				return err
			}
			s.clearDownloadBackoff()
			return nil
		}
	}

	// Pre-create writable temp file BEFORE issuing HTTP GET so permission errors never waste download quota.
	tmpFile, canCache, err := s.openWritableTemp()
	if err != nil {
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("storage not writable before download: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	// Download filter file with per-read idle/stall timeout (supports slow links without fixed total timeout).
	dlCtx, dlCancel := context.WithCancel(ctx)
	defer dlCancel()

	fReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, m.URL, nil)
	if err != nil {
		cleanupTmp()
		return err
	}
	fReq.Header.Set("User-Agent", "nrds-dns/1.0")
	fResp, err := s.client.Do(fReq)
	if err != nil {
		cleanupTmp()
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("fetch filter: %w", err)
	}
	defer fResp.Body.Close()
	if fResp.StatusCode == http.StatusTooManyRequests {
		cleanupTmp()
		minWait := parseRetryAfter(fResp.Header.Get("Retry-After"))
		if minWait < time.Hour {
			minWait = time.Hour
		}
		s.recordDownloadFailure(wantHash, minWait)
		return fmt.Errorf("filter HTTP 429 (backing off %s)", minWait.Round(time.Second))
	}
	if fResp.StatusCode != http.StatusOK {
		cleanupTmp()
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("filter HTTP %d", fResp.StatusCode)
	}

	idleReader := newIdleTimeoutReader(io.LimitReader(fResp.Body, 512<<20), s.idleTimeout, dlCancel)
	gotHash, written, copyErr := copyAndHashToFile(tmpFile, idleReader)
	idleReader.Stop()
	if closeErr := tmpFile.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("read filter: %w", copyErr)
	}
	defer os.Remove(tmpPath) // no-op once renamed into place

	if m.Bytes > 0 && written != m.Bytes {
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("size mismatch: got %d bytes, want %d", written, m.Bytes)
	}
	if gotHash != wantHash {
		s.recordDownloadFailure(wantHash, 0)
		return fmt.Errorf("sha256 mismatch: got %s, want %s", gotHash, wantHash)
	}

	debug.FreeOSMemory() // make room first: until the swap, the old and the new filter are both in memory
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return err
	}

	// Release safety check runs inside activateBytes BEFORE swapping snapshot or replacing the disk cache.
	if err := s.activateBytes(raw, m.Date, gotHash, m.URL, m.MustMatch); err != nil {
		// Verified sha256 payload failed validation: remember so we never re-download this bad build.
		s.markRejected(wantHash)
		return err
	}

	s.clearDownloadBackoff()

	// The validated download becomes the local cache by an atomic rename when cache dir is writable.
	if canCache && s.cfg.FilterFile != "" {
		if err := os.Rename(tmpPath, s.cfg.FilterFile); err != nil {
			log.Printf("syncer: warning: failed to cache %s: %v", s.cfg.FilterFile, err)
		}
	}
	return nil
}

func (s *Syncer) markRejected(hash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rejectedHashes) > 64 {
		s.rejectedHashes = make(map[string]struct{})
	}
	s.rejectedHashes[hash] = struct{}{}
}

// openWritableTemp prepares a temp file BEFORE downloading. If FilterFile's directory is not writable,
// falls back to os.TempDir() so downloads still succeed in memory without burning quota in a retry loop.
func (s *Syncer) openWritableTemp() (f *os.File, canCache bool, err error) {
	if s.cfg.FilterFile != "" {
		dir := filepath.Dir(s.cfg.FilterFile)
		if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
			if tf, openErr := os.OpenFile(s.cfg.FilterFile+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); openErr == nil {
				return tf, true, nil
			} else {
				s.warnCacheUnwritable(openErr)
			}
		} else {
			s.warnCacheUnwritable(mkErr)
		}
	}
	tf, err := os.CreateTemp("", "nrds-filter-*.tmp")
	if err != nil {
		return nil, false, err
	}
	return tf, false, nil
}

func (s *Syncer) warnCacheUnwritable(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.warnedCacheDir {
		s.warnedCacheDir = true
		log.Printf("syncer: warning: cache path %s is not writable (%v); falling back to temporary storage (filter will not persist across restarts)", s.cfg.FilterFile, err)
	}
}

func (s *Syncer) loadLocalFile(path, source string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if s.snap.Load() != nil && fi.ModTime().Equal(s.lastFileMtime) {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256Hex(raw)
	if err := s.activateBytes(raw, fi.ModTime().UTC().Format("2006-01-02"), sum, source+":"+path, nil); err != nil {
		return err
	}
	s.lastFileMtime = fi.ModTime()
	return nil
}

// activateBytes parses a filter file and swaps it in, unless it fails window, canary, or must-match checks.
func (s *Syncer) activateBytes(raw []byte, date, sum, source string, mustMatch []string) error {
	f, err := twolayer.Parse(raw)
	if err != nil {
		return err
	}
	if s.cfg.ExpectedWindowDays > 0 && int(f.Header.WindowDays) != s.cfg.ExpectedWindowDays {
		return fmt.Errorf("release safety check rejected filter (%s): header window_days=%d != expected %d",
			source, f.Header.WindowDays, s.cfg.ExpectedWindowDays)
	}
	canaries := s.cfg.CanaryDomains
	if len(canaries) == 0 {
		canaries = DefaultCanaryDomains
	}
	for _, dom := range canaries {
		if f.Contains(dom) {
			return fmt.Errorf("release safety check rejected filter (%s): canary domain %q matched filter", source, dom)
		}
	}
	for _, dom := range mustMatch {
		if !f.Contains(dom) {
			return fmt.Errorf("release safety check rejected filter (%s): must_match domain %q missed filter", source, dom)
		}
	}
	builtAt := parseBuiltTime(f.Header.Built, date)
	if date == "" && !builtAt.IsZero() {
		date = builtAt.UTC().Format("2006-01-02")
	}
	s.snap.Store(&Snapshot{
		Filter:   f,
		Date:     date,
		BuiltAt:  builtAt,
		SHA256:   sum,
		LoadedAt: time.Now().UTC(),
		Source:   source,
	})
	log.Printf("syncer: loaded filter (%s): window=%dd count=%d size=%.1fMB source=%s",
		date, f.Header.WindowDays, f.Header.New, float64(len(raw))/(1024*1024), source)
	return nil
}

func (s *Syncer) warnIfStale() {
	snap := s.snap.Load()
	if snap == nil {
		return
	}
	age := snap.AgeDays(time.Now())
	if age < 3 {
		return
	}
	today := time.Now().UTC().Format("2006-01-02")
	s.mu.Lock()
	if s.lastStaleWarnDay == today {
		s.mu.Unlock()
		return
	}
	s.lastStaleWarnDay = today
	s.mu.Unlock()
	log.Printf("syncer: warning: active filter is %d days old (date=%s built=%s)", age, snap.Date, snap.Filter.Header.Built)
}

func parseBuiltTime(built, date string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04 UTC", "2006-01-02 15:04:05 UTC", time.RFC3339} {
		if t, err := time.Parse(layout, strings.TrimSpace(built)); err == nil {
			return t.UTC()
		}
	}
	if t, err := time.Parse("2006-01-02", strings.TrimSpace(date)); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func isValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parseRetryAfter(val string) time.Duration {
	v := strings.TrimSpace(val)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

type idleTimeoutReader struct {
	r       io.Reader
	timeout time.Duration
	timer   *time.Timer
	cancel  context.CancelFunc
}

func newIdleTimeoutReader(r io.Reader, timeout time.Duration, cancel context.CancelFunc) *idleTimeoutReader {
	ir := &idleTimeoutReader{
		r:       r,
		timeout: timeout,
		cancel:  cancel,
	}
	ir.timer = time.AfterFunc(timeout, cancel)
	return ir
}

func (ir *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.timer.Reset(ir.timeout)
	}
	return n, err
}

func (ir *idleTimeoutReader) Stop() {
	ir.timer.Stop()
}

func copyAndHashToFile(dst *os.File, src io.Reader) (sum string, written int64, err error) {
	h := sha256.New()
	written, err = io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return "", written, err
	}
	return hex.EncodeToString(h.Sum(nil)), written, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
