package syncer

import (
	"bufio"
	"context"
	"errors"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
)

// Allowlist holds normalized domains that bypass NRD blocking.
type Allowlist struct {
	domains   map[string]struct{} // domain and all subdomains bypass
	exactHost map[string]struct{} // exact hostname only (e.g. manifest endpoint host)
}

// Allowed returns true if host is explicitly allowlisted (exact host or domain/parent suffix).
func (a *Allowlist) Allowed(host string) bool {
	if a == nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if _, ok := a.exactHost[h]; ok {
		return true
	}
	if len(a.domains) == 0 {
		return false
	}
	for {
		if _, ok := a.domains[h]; ok {
			return true
		}
		idx := strings.IndexByte(h, '.')
		if idx < 0 {
			return false
		}
		h = h[idx+1:]
	}
}

// AllowlistStore manages an atomically hot-reloaded Allowlist from inline entries and an optional file.
type AllowlistStore struct {
	file        string
	inline      []string
	exactHosts  []string
	cur         atomic.Pointer[Allowlist]
	lastModTime time.Time
	hadFile     bool
}

// NewAllowlistStore creates an AllowlistStore and loads initial entries.
func NewAllowlistStore(file string, inline []string, exactHosts []string) *AllowlistStore {
	s := &AllowlistStore{
		file:       strings.TrimSpace(file),
		inline:     inline,
		exactHosts: exactHosts,
	}
	s.cur.Store(buildAllowlist(inline, nil, exactHosts))
	s.Reload()
	return s
}

// Allowlist returns the active Allowlist snapshot.
func (s *AllowlistStore) Allowlist() *Allowlist {
	if s == nil {
		return nil
	}
	return s.cur.Load()
}

// Reload checks the allowlist file mtime and reloads it if changed or removed.
func (s *AllowlistStore) Reload() {
	if s == nil || s.file == "" {
		return
	}
	fi, err := os.Stat(s.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && s.hadFile {
			al := buildAllowlist(s.inline, nil, s.exactHosts)
			s.cur.Store(al)
			s.lastModTime = time.Time{}
			s.hadFile = false
			log.Printf("allowlist: file removed; reset to inline entries (%d entries)", len(al.domains))
		}
		return
	}
	if s.hadFile && fi.ModTime().Equal(s.lastModTime) {
		return
	}
	fh, err := os.Open(s.file)
	if err != nil {
		return
	}
	defer fh.Close()
	var lines []string
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "\uFEFF") // strip UTF-8 BOM (e.g. Windows Notepad)
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	al := buildAllowlist(s.inline, lines, s.exactHosts)
	s.cur.Store(al)
	s.lastModTime = fi.ModTime()
	s.hadFile = true
	log.Printf("allowlist: reloaded (%d entries)", len(al.domains))
}

// RunPeriodically watches the allowlist file for changes until ctx is canceled.
func (s *AllowlistStore) RunPeriodically(ctx context.Context) {
	if s == nil || s.file == "" {
		return
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Reload()
		}
	}
}

// ExtractPublicHost extracts a normalized non-IP hostname from a URL for self-bypass loop protection.
func ExtractPublicHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return ""
	}
	return h
}

// normalizeAllowEntry accepts plain domains, *.domain, ||domain^, @@||domain^, and Unicode IDNs.
func normalizeAllowEntry(raw string) string {
	s := strings.TrimPrefix(raw, "\uFEFF")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Support common Adblock / wildcard formats pasted by users
	s = strings.TrimPrefix(s, "@@")
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	if idx := strings.IndexAny(s, "^/$"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" {
		return ""
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if !strings.Contains(ascii, ".") || strings.ContainsAny(ascii, " \t*?") {
		return ""
	}
	return ascii
}

func buildAllowlist(inline, fileLines, exactHosts []string) *Allowlist {
	doms := make(map[string]struct{}, len(inline)+len(fileLines))
	for _, list := range [][]string{inline, fileLines} {
		for _, item := range list {
			if dom := normalizeAllowEntry(item); dom != "" {
				doms[dom] = struct{}{}
			}
		}
	}
	exact := make(map[string]struct{}, len(exactHosts))
	for _, host := range exactHosts {
		if h := normalizeAllowEntry(host); h != "" {
			exact[h] = struct{}{}
		}
	}
	return &Allowlist{domains: doms, exactHost: exact}
}
