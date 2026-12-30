package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/domainkits/nrd-filter/pihole/internal/twolayer"
)

func makeValidTestFilter(windowDays uint16) []byte {
	h := twolayer.Header{
		WindowDays: windowDays,
		Built:      "2026-12-29 18:16 UTC",
		New:        100,
		Bits:       8,
		Layer1:     twolayer.Layer{Seg: 8, Nseg: 2, Cells: 32},
		Layer2:     twolayer.Layer{Seg: 8, Nseg: 2, Cells: 32},
	}
	hdr, _ := json.Marshal(h)
	body := make([]byte, h.Layer1.Cells+(h.Layer2.Cells+7)/8)
	body[0] = 0x5A
	body[h.Layer1.Cells] = 0x01
	var buf bytes.Buffer
	buf.Write(hdr)
	buf.WriteByte('\n')
	buf.Write(body)
	raw := buf.Bytes()
	for b := byte(1); b < 255; b++ {
		raw[len(hdr)+1] = b
		f, err := twolayer.Parse(raw)
		if err != nil {
			continue
		}
		clean := true
		for _, c := range DefaultCanaryDomains {
			if f.Contains(c) {
				clean = false
				break
			}
		}
		if clean {
			return raw
		}
	}
	panic("could not construct clean test filter")
}

func TestSyncerRejectsMissingRequiredFieldsAndWrongWindow(t *testing.T) {
	raw30 := makeValidTestFilter(30)
	var activeCase atomic.Int32
	var binDownloads atomic.Int32

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			m := Manifest{
				Version:    1,
				Date:       "2026-12-29",
				WindowDays: 30,
				Bytes:      int64(len(raw30)),
				SHA256:     sha256Hex(raw30),
				URL:        srv.URL + "/filter.bin",
			}
			switch activeCase.Load() {
			case 0:
				m.SHA256 = ""
			case 1:
				m.WindowDays = 7
			case 2:
				m.Version = 0
			case 3:
				m.Date = ""
			case 4:
				m.Bytes = 0
			case 5:
				m.URL = ""
			}
			_ = json.NewEncoder(w).Encode(m)
		case "/filter.bin":
			binDownloads.Add(1)
			_, _ = w.Write(raw30)
		}
	}))
	defer srv.Close()

	syn := New(Config{
		ManifestURL:        srv.URL + "/manifest.json",
		FilterFile:         filepath.Join(t.TempDir(), "nrd-30d.bin"),
		ExpectedWindowDays: 30,
		HTTPClient:         srv.Client(),
	})

	// All 6 invalid manifest cases (missing sha256, wrong window, missing version/date/bytes/url)
	// must be rejected BEFORE downloading filter.bin.
	for i := int32(0); i < 6; i++ {
		activeCase.Store(i)
		if err := syn.SyncOnce(context.Background()); err == nil {
			t.Fatalf("case %d: expected manifest rejection", i)
		}
	}
	if binDownloads.Load() != 0 {
		t.Fatalf("expected 0 filter downloads across all invalid manifests, got %d", binDownloads.Load())
	}

	// Valid manifest downloads once and loads
	activeCase.Store(99)
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("expected valid sync, got %v", err)
	}
	if binDownloads.Load() != 1 || syn.Current() == nil {
		t.Fatalf("expected 1 download and loaded snapshot, got downloads=%d snap=%v", binDownloads.Load(), syn.Current())
	}
}

func TestSyncerNeverRedownloadsRejectedHashAndBacksOffOnMismatch(t *testing.T) {
	h := twolayer.Header{
		WindowDays: 30,
		Built:      "2026-12-29 18:16 UTC",
		New:        100,
		Bits:       8,
		Layer1:     twolayer.Layer{Seg: 8, Nseg: 2, Cells: 32},
		Layer2:     twolayer.Layer{Seg: 8, Nseg: 2, Cells: 32},
	}
	hdr, _ := json.Marshal(h)
	badRaw := append(append(hdr, '\n'), make([]byte, 36)...)

	var binDownloads atomic.Int32
	var mismatchMode atomic.Bool

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			wantHash := sha256Hex(badRaw)
			if mismatchMode.Load() {
				wantHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			}
			_ = json.NewEncoder(w).Encode(Manifest{
				Version:    1,
				Date:       "2026-12-29",
				WindowDays: 30,
				Bytes:      int64(len(badRaw)),
				SHA256:     wantHash,
				URL:        srv.URL + "/filter.bin",
			})
		case "/filter.bin":
			binDownloads.Add(1)
			_, _ = w.Write(badRaw)
		}
	}))
	defer srv.Close()

	syn := New(Config{
		ManifestURL:     srv.URL + "/manifest.json",
		FilterFile:      filepath.Join(t.TempDir(), "nrd-30d.bin"),
		RefreshInterval: time.Hour,
		HTTPClient:      srv.Client(),
	})

	// 1. Verified bad payload: downloaded ONCE, rejected, never downloaded again across repeated SyncOnce calls
	for i := 0; i < 5; i++ {
		if err := syn.SyncOnce(context.Background()); err == nil {
			t.Fatalf("call %d: expected rejection", i)
		}
	}
	if binDownloads.Load() != 1 {
		t.Fatalf("rejected sha256 should only be downloaded once, got %d", binDownloads.Load())
	}

	// 2. SHA256 mismatch: enters backoff immediately, subsequent immediate SyncOnce does not hammer filter.bin
	mismatchMode.Store(true)
	binDownloads.Store(0)
	for i := 0; i < 5; i++ {
		_ = syn.SyncOnce(context.Background())
	}
	if binDownloads.Load() != 1 {
		t.Fatalf("expected backoff to block immediate retries after mismatch, got %d downloads", binDownloads.Load())
	}
}

// TestSyncer14DayFlakyNetworkStaysUnderDailyQuota reproduces R1 (10%/30% manifest drops + 90% filter drops)
// over 14 simulated days and asserts max downloads in any single UTC day stays strictly <= 9.
func TestSyncer14DayFlakyNetworkStaysUnderDailyQuota(t *testing.T) {
	raw30 := makeValidTestFilter(30)

	for _, manifestDropPct := range []int{10, 30, 50} {
		rng := rand.New(rand.NewSource(int64(42 + manifestDropPct)))
		simNow := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		dailyDownloads := map[string]int{}
		currentHash := "1111111111111111111111111111111111111111111111111111111111111111"

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/manifest.json":
				if rng.Intn(100) < manifestDropPct {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_ = json.NewEncoder(w).Encode(Manifest{
					Version:    1,
					Date:       simNow.Format("2006-01-02"),
					WindowDays: 30,
					Bytes:      int64(len(raw30)),
					SHA256:     currentHash,
					URL:        srv.URL + "/filter.bin",
				})
			case "/filter.bin":
				dailyDownloads[simNow.Format("2006-01-02")]++
				// 90% broken/truncated download (causes size/sha256 failure)
				if rng.Intn(100) < 90 {
					_, _ = w.Write(raw30[:10])
					return
				}
				_, _ = w.Write(raw30)
			}
		}))

		syn := New(Config{
			ManifestURL:     srv.URL + "/manifest.json",
			FilterFile:      filepath.Join(t.TempDir(), "nrd-30d.bin"),
			RefreshInterval: time.Hour,
			HTTPClient:      srv.Client(),
		})
		syn.nowFunc = func() time.Time { return simNow }

		end := simNow.Add(14 * 24 * time.Hour)
		lastDay := ""
		for simNow.Before(end) {
			day := simNow.Format("2006-01-02")
			if day != lastDay {
				// Simulate daily manifest rotation (once per UTC day, new hash that still fails 90%)
				lastDay = day
				b := make([]byte, 32)
				for i := range b {
					b[i] = byte(simNow.Day() + i)
				}
				currentHash = sha256Hex(b)
			}
			_ = syn.SyncOnce(context.Background())
			simNow = simNow.Add(syn.nextPollDelay())
		}
		srv.Close()

		maxDay := 0
		for day, count := range dailyDownloads {
			if count > maxDay {
				maxDay = count
			}
			if count > 9 {
				t.Fatalf("manifestDrop=%d%%: day %s had %d downloads (> 9 limit!)", manifestDropPct, day, count)
			}
		}
		t.Logf("manifestDrop=%d%% over 14 days: max downloads/day = %d (<= 9)", manifestDropPct, maxDay)
	}
}

// TestSyncerColdStartOfflineRecoversInOneMinute verifies P4: when no filter is loaded yet and
// manifest fetches fail (e.g. during a Pi-hole restart), nextPollDelay retries the free manifest
// every 1 minute instead of waiting a full hour.
func TestSyncerColdStartOfflineRecoversInOneMinute(t *testing.T) {
	var online atomic.Bool
	raw30 := makeValidTestFilter(30)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/manifest.json":
			_ = json.NewEncoder(w).Encode(Manifest{
				Version:    1,
				Date:       "2026-12-29",
				WindowDays: 30,
				Bytes:      int64(len(raw30)),
				SHA256:     sha256Hex(raw30),
				URL:        srv.URL + "/filter.bin",
			})
		case "/filter.bin":
			_, _ = w.Write(raw30)
		}
	}))
	defer srv.Close()

	simNow := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	syn := New(Config{
		ManifestURL:     srv.URL + "/manifest.json",
		FilterFile:      filepath.Join(t.TempDir(), "nrd-30d.bin"),
		RefreshInterval: time.Hour,
		HTTPClient:      srv.Client(),
	})
	syn.nowFunc = func() time.Time { return simNow }

	// Offline for 5 minutes: polls free manifest every 1 minute (never waiting 1h or 6h)
	for i := 0; i < 5; i++ {
		_ = syn.SyncOnce(context.Background())
		d := syn.nextPollDelay()
		if d != time.Minute {
			t.Fatalf("offline minute %d: expected nextPollDelay=1m, got %s", i, d)
		}
		simNow = simNow.Add(d)
	}
	// Come online: next 1m poll loads immediately and switches to normal 1h refresh
	online.Store(true)
	if err := syn.SyncOnce(context.Background()); err != nil || syn.Current() == nil {
		t.Fatalf("expected immediate load after coming online, err=%v", err)
	}
	if d := syn.nextPollDelay(); d != time.Hour {
		t.Fatalf("after load expected nextPollDelay=1h, got %s", d)
	}
}

func TestSyncerIdleTimeoutAllowsSlowTrickleAndAbortsStall(t *testing.T) {
	raw30 := makeValidTestFilter(30)
	var stall atomic.Bool

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_ = json.NewEncoder(w).Encode(Manifest{
				Version:    1,
				Date:       "2026-12-29",
				WindowDays: 30,
				Bytes:      int64(len(raw30)),
				SHA256:     sha256Hex(raw30),
				URL:        srv.URL + "/filter.bin",
			})
		case "/filter.bin":
			fl, _ := w.(http.Flusher)
			if stall.Load() {
				_, _ = w.Write(raw30[:10])
				if fl != nil {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
				return
			}
			chunk := (len(raw30) + 4) / 5
			for off := 0; off < len(raw30); off += chunk {
				end := off + chunk
				if end > len(raw30) {
					end = len(raw30)
				}
				_, _ = w.Write(raw30[off:end])
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(40 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()

	syn := New(Config{
		ManifestURL:     srv.URL + "/manifest.json",
		FilterFile:      filepath.Join(t.TempDir(), "nrd-30d.bin"),
		IdleReadTimeout: 120 * time.Millisecond,
	})
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("expected slow trickle download to succeed, got %v", err)
	}

	stall.Store(true)
	syn2 := New(Config{
		ManifestURL:     srv.URL + "/manifest.json",
		FilterFile:      filepath.Join(t.TempDir(), "nrd-30d.bin"),
		IdleReadTimeout: 120 * time.Millisecond,
	})
	t0 := time.Now()
	if err := syn2.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected stalled download to fail")
	}
	if time.Since(t0) > time.Second {
		t.Fatalf("stalled download took too long to abort: %s", time.Since(t0))
	}
}
