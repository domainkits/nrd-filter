package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/domainkits/nrd-filter/pihole/internal/dnsproxy"
	"github.com/domainkits/nrd-filter/pihole/internal/syncer"
	"github.com/miekg/dns"
)

const (
	defaultWindowDays      = 30
	defaultManifestPattern = "https://domainkits.com/nrd-lookup-table/NRDS-%dd.json"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func resolveHealthListen() string {
	raw, ok := os.LookupEnv("NRDS_HEALTH_LISTEN")
	if !ok {
		return "127.0.0.1:8080"
	}
	v := strings.TrimSpace(raw)
	switch strings.ToLower(v) {
	case "", "none", "off":
		return ""
	default:
		return v
	}
}

func resolveManifestURL(windowDays int) (url string, isDefault bool) {
	raw, ok := os.LookupEnv("NRDS_MANIFEST_URL")
	if !ok {
		return fmt.Sprintf(defaultManifestPattern, windowDays), true
	}
	v := strings.TrimSpace(raw)
	switch strings.ToLower(v) {
	case "", "none", "off":
		return "", false
	default:
		return v, false
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeUpstreams(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("NRDS_UPSTREAM must not be empty")
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if _, _, err := net.SplitHostPort(item); err == nil {
			out = append(out, item)
			continue
		}
		// Allow bare IP or hostname and default to port 53 with a startup notice
		host := strings.Trim(item, "[]")
		if host == "" {
			return nil, fmt.Errorf("invalid NRDS_UPSTREAM entry %q", item)
		}
		addr := net.JoinHostPort(host, "53")
		log.Printf("upstream %q had no port; using %s", item, addr)
		out = append(out, addr)
	}
	return out, nil
}

func parseBoolEnv(key string, defaultVal bool) bool {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return defaultVal
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		log.Fatalf("invalid %s=%q (expected true/false/yes/no/1/0)", key, raw)
		return defaultVal
	}
}

func main() {
	// The filter is one large pointer-free block. A small GC percentage keeps the heap close to its
	// size instead of letting it grow to twice that between collections.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(20)
	}

	listenAddr := envOr("NRDS_LISTEN", ":5353")
	upstreams, err := normalizeUpstreams(splitCSV(envOr("NRDS_UPSTREAM", "1.1.1.1:53,9.9.9.9:53")))
	if err != nil {
		log.Fatalf("invalid NRDS_UPSTREAM: %v", err)
	}

	windowDays, err := strconv.Atoi(envOr("NRDS_WINDOW_DAYS", strconv.Itoa(defaultWindowDays)))
	if err != nil || windowDays <= 0 {
		log.Fatalf("invalid NRDS_WINDOW_DAYS: %q", os.Getenv("NRDS_WINDOW_DAYS"))
	}
	manifestURL, usingDefaultManifest := resolveManifestURL(windowDays)
	if usingDefaultManifest && windowDays != 7 && windowDays != 30 && windowDays != 60 {
		log.Fatalf("unsupported NRDS_WINDOW_DAYS=%d for built-in manifest (expected 7, 30, or 60)", windowDays)
	}

	filterFile := envOr("NRDS_FILTER_FILE", fmt.Sprintf("/data/NRDS-%dd.bin", windowDays))
	allowFile := envOr("NRDS_ALLOWLIST_FILE", "/data/allowlist.txt")
	inlineAllow := splitCSV(os.Getenv("NRDS_ALLOW"))

	mode := strings.ToLower(envOr("NRDS_MODE", dnsproxy.ModeBlock))
	if mode != dnsproxy.ModeBlock && mode != dnsproxy.ModeAudit {
		log.Fatalf("invalid NRDS_MODE=%q (expected %q or %q)", mode, dnsproxy.ModeBlock, dnsproxy.ModeAudit)
	}
	blockAction := strings.ToLower(envOr("NRDS_BLOCK_ACTION", dnsproxy.ActionNull))
	if blockAction != dnsproxy.ActionNull && blockAction != dnsproxy.ActionNXDomain {
		log.Fatalf("invalid NRDS_BLOCK_ACTION=%q (expected %q or %q)", blockAction, dnsproxy.ActionNull, dnsproxy.ActionNXDomain)
	}

	healthListen := resolveHealthListen()
	logBlocked := parseBoolEnv("NRDS_LOG_BLOCKED", mode == dnsproxy.ModeAudit)

	ttl64, err := strconv.ParseUint(envOr("NRDS_BLOCK_TTL", "60"), 10, 32)
	if err != nil {
		log.Fatalf("invalid NRDS_BLOCK_TTL: %v", err)
	}

	refreshInterval, err := time.ParseDuration(envOr("NRDS_REFRESH_INTERVAL", "1h"))
	if err != nil || refreshInterval <= 0 {
		log.Fatalf("invalid NRDS_REFRESH_INTERVAL: %q", os.Getenv("NRDS_REFRESH_INTERVAL"))
	}
	canaries := splitCSV(os.Getenv("NRDS_CANARY_DOMAINS"))

	expectedWindow := 0
	if _, hasCustomManifest := os.LookupEnv("NRDS_MANIFEST_URL"); !hasCustomManifest || os.Getenv("NRDS_WINDOW_DAYS") != "" {
		expectedWindow = windowDays
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	syn := syncer.New(syncer.Config{
		ManifestURL:        manifestURL,
		FilterFile:         filterFile,
		AllowlistFile:      allowFile,
		InlineAllow:        inlineAllow,
		RefreshInterval:    refreshInterval,
		ExpectedWindowDays: expectedWindow,
		CanaryDomains:      canaries,
	})

	// Fast local-only cache load first (never blocks startup on network I/O).
	if err := syn.LoadCachedLocal(); err != nil && !os.IsNotExist(err) {
		log.Printf("startup: local cache not loaded (%v)", err)
	}

	handler := dnsproxy.NewHandler(dnsproxy.Config{
		Upstreams:   upstreams,
		Mode:        mode,
		BlockAction: blockAction,
		BlockTTL:    uint32(ttl64),
		LogBlocked:  logBlocked,
	}, syn, syn)

	// Bind UDP and TCP sockets synchronously so port conflicts exit immediately (fail fast).
	udpConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		log.Fatalf("failed to listen on UDP %s: %v", listenAddr, err)
	}
	tcpLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = udpConn.Close()
		log.Fatalf("failed to listen on TCP %s: %v", listenAddr, err)
	}

	udpSrv := &dns.Server{PacketConn: udpConn, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}

	srvErrCh := make(chan error, 2)
	go func() {
		log.Printf("nrd-filter listening on UDP %s (mode=%s action=%s window=%dd upstreams=%v)", listenAddr, mode, blockAction, windowDays, upstreams)
		if err := udpSrv.ActivateAndServe(); err != nil && ctx.Err() == nil {
			srvErrCh <- fmt.Errorf("UDP server stopped: %w", err)
		}
	}()
	go func() {
		log.Printf("nrd-filter listening on TCP %s", listenAddr)
		if err := tcpSrv.ActivateAndServe(); err != nil && ctx.Err() == nil {
			srvErrCh <- fmt.Errorf("TCP server stopped: %w", err)
		}
	}()

	// Start remote sync in background AFTER DNS listeners are serving.
	log.Printf("filter=%s manifest=%s refresh=%s", filterFile, manifestURL, refreshInterval)
	go syn.RunPeriodically(ctx)

	var httpSrv *http.Server
	if healthListen != "" {
		healthLn, err := net.Listen("tcp", healthListen)
		if err != nil {
			log.Printf("warning: health endpoint disabled (failed to listen on %s: %v)", healthListen, err)
		} else {
			mux := http.NewServeMux()
			mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				snap := syn.Current()
				if snap == nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "loading"})
					return
				}
				payload := map[string]any{
					"status":      "ok",
					"date":        snap.Date,
					"built":       snap.Filter.Header.Built,
					"window_days": snap.Filter.Header.WindowDays,
					"count":       snap.Filter.Header.New,
				}
				if age := snap.AgeDays(time.Now()); age >= 0 {
					payload["age_days"] = age
				}
				_ = json.NewEncoder(w).Encode(payload)
			})
			httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				log.Printf("health endpoint listening on http://%s/healthz", healthListen)
				if err := httpSrv.Serve(healthLn); err != nil && err != http.ErrServerClosed {
					log.Printf("health server error: %v", err)
				}
			}()
		}
	}

	select {
	case <-ctx.Done():
		log.Println("shutting down nrd-filter...")
	case srvErr := <-srvErrCh:
		log.Printf("fatal server error: %v", srvErr)
		stop()
	}

	_ = udpSrv.Shutdown()
	_ = tcpSrv.Shutdown()
	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}
}
