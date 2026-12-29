package dnsproxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/domainkits/nrd-filter/pihole/internal/syncer"
	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

const (
	ModeBlock = "block"
	ModeAudit = "audit"

	ActionNull     = "null"
	ActionNXDomain = "nxdomain"

	upstreamCooldown = 30 * time.Second
)

// Checker answers whether a registrable domain (eTLD+1) is newly registered.
type Checker interface {
	Check(ctx context.Context, regDomain string) (isNew bool, windowDays uint16)
}

// AllowlistProvider returns the currently active domain allowlist.
type AllowlistProvider interface {
	Allowlist() *syncer.Allowlist
}

// Config controls DNS proxy behavior.
type Config struct {
	Upstreams   []string
	Mode        string // "block" or "audit"
	BlockAction string // "null" (0.0.0.0/:: + EDE 15) or "nxdomain" (NXDOMAIN + EDE 15)
	BlockTTL    uint32
	LogBlocked  bool
	Timeout     time.Duration
}

// Handler implements dns.Handler as a stateless lookup and forwarding proxy.
type Handler struct {
	cfg       Config
	checker   Checker
	allow     AllowlistProvider
	udpClient *dns.Client
	tcpClient *dns.Client

	upMu      sync.Mutex
	failUntil map[string]time.Time
}

// NewHandler creates a stateless DNS handler backed by checker and optional allowlist provider.
func NewHandler(cfg Config, checker Checker, allow AllowlistProvider) *Handler {
	if cfg.Mode == "" {
		cfg.Mode = ModeBlock
	}
	if cfg.BlockAction == "" {
		cfg.BlockAction = ActionNull
	}
	if cfg.BlockTTL == 0 {
		cfg.BlockTTL = 60
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 4 * time.Second
	}
	return &Handler{
		cfg:       cfg,
		checker:   checker,
		allow:     allow,
		udpClient: &dns.Client{Net: "udp", Timeout: cfg.Timeout},
		tcpClient: &dns.Client{Net: "tcp", Timeout: cfg.Timeout},
		failUntil: make(map[string]time.Time, len(cfg.Upstreams)),
	}
}

// localSuffixes are reserved/private DNS suffixes that are always forwarded without NRD lookup.
var localSuffixes = []string{
	".local",
	".lan",
	".home",
	".internal",
	".localdomain",
	".test",
	".example",
	".invalid",
	".localhost",
	".corp",
	".intranet",
	".private",
	".docker",
	".arpa",
}

// RegistrableDomain extracts the eTLD+1 registrable domain from a DNS qname.
// Known local/private suffixes return "" so they are forwarded directly without querying the NRD filter.
// Private PSL suffixes (e.g. user.github.io) resolve using only their ICANN suffix ("github.io").
// Newly delegated TLDs not yet in the embedded PSL (e.g. .web) fall back to a single-label TLD.
func RegistrableDomain(qname string) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if host == "" || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return ""
	}
	for _, suf := range localSuffixes {
		if strings.HasSuffix(host, suf) {
			return ""
		}
	}

	labels := strings.Split(host, ".")
	// Walk from right to left to find the longest ICANN public suffix.
	icannSuffixLabels := 0
	for i := 0; i < len(labels); i++ {
		cand := strings.Join(labels[i:], ".")
		suf, icann := publicsuffix.PublicSuffix(cand)
		if icann && suf == cand {
			icannSuffixLabels = len(labels) - i
			break
		}
	}
	if icannSuffixLabels == 0 {
		// Newly delegated gTLD not yet present in the embedded PSL (e.g. .web).
		icannSuffixLabels = 1
	}
	if len(labels) <= icannSuffixLabels {
		return ""
	}
	return strings.Join(labels[len(labels)-icannSuffixLabels-1:], ".")
}

// ServeDNS checks the query against the NRD filter and forwards misses to upstream.
func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) > 0 && h.checker != nil {
		q := r.Question[0]
		qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		regDom := RegistrableDomain(qname)

		if regDom != "" {
			allowed := false
			if h.allow != nil {
				if al := h.allow.Allowlist(); al != nil && al.Allowed(qname) {
					allowed = true
				}
			}
			if !allowed {
				ctx, cancel := context.WithTimeout(context.Background(), h.cfg.Timeout)
				isNew, windowDays := h.checker.Check(ctx, regDom)
				cancel()
				if isNew {
					if h.cfg.Mode == ModeAudit {
						if h.cfg.LogBlocked {
							log.Printf("AUDIT-NRD qname=%s domain=%s qtype=%s", qname, regDom, dns.TypeToString[q.Qtype])
						}
					} else {
						if h.cfg.LogBlocked {
							log.Printf("BLOCK-NRD qname=%s domain=%s qtype=%s", qname, regDom, dns.TypeToString[q.Qtype])
						}
						resp := h.buildBlockedReply(r, q, windowDays)
						_ = w.WriteMsg(resp)
						return
					}
				}
			}
		}
	}

	network := w.RemoteAddr().Network()
	resp, err := h.forward(network, r)
	if err != nil {
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(fail)
		return
	}

	resp.Compress = true
	if !strings.HasPrefix(network, "tcp") {
		fitUDPResponse(resp, r)
	}
	_ = w.WriteMsg(resp)
}

// fitUDPResponse ensures a UDP reply fits within the client's advertised buffer size
// (512 bytes without EDNS0, or the client's EDNS0 UDP payload size) and sets TC=1 when truncated.
func fitUDPResponse(resp, req *dns.Msg) {
	maxSize := dns.MinMsgSize
	clientEDNS := req.IsEdns0()
	if clientEDNS != nil {
		if sz := int(clientEDNS.UDPSize()); sz > maxSize {
			maxSize = sz
		}
	} else if len(resp.Extra) > 0 {
		// RFC 6891: do not send OPT to a client that did not advertise EDNS0.
		filtered := resp.Extra[:0]
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				filtered = append(filtered, rr)
			}
		}
		resp.Extra = filtered
	}
	resp.Compress = true
	if resp.Len() <= maxSize {
		return
	}
	if wire, err := resp.Pack(); err == nil && len(wire) <= maxSize {
		return
	}
	resp.Truncate(maxSize)
	if wire, err := resp.Pack(); err != nil || len(wire) > maxSize {
		// Last-resort fallback: keep only question + OPT (if client used EDNS0) and mark TC=1.
		var opt dns.RR
		if clientEDNS != nil {
			for _, rr := range resp.Extra {
				if rr.Header().Rrtype == dns.TypeOPT {
					opt = rr
					break
				}
			}
		}
		resp.Answer = nil
		resp.Ns = nil
		resp.Extra = nil
		if opt != nil {
			resp.Extra = []dns.RR{opt}
		}
		resp.Truncated = true
	}
}

func (h *Handler) buildBlockedReply(r *dns.Msg, q dns.Question, windowDays uint16) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = false
	resp.RecursionAvailable = true
	resp.Compress = true

	if h.cfg.BlockAction == ActionNXDomain {
		resp.Rcode = dns.RcodeNameError
	} else {
		resp.Rcode = dns.RcodeSuccess
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.cfg.BlockTTL},
				A:   net.IPv4zero,
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.cfg.BlockTTL},
				AAAA: net.IPv6zero,
			})
		}
	}

	extraText := "Blocked by NRDS filter"
	if windowDays > 0 {
		extraText = fmt.Sprintf("Blocked by NRDS %dd filter", windowDays)
	}
	// Attach RFC 8914 Extended DNS Error (EDE 15 = Blocked) so Pi-hole v6 logs "Blocked (upstream EDE 15)"
	opt := &dns.OPT{
		Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232},
		Option: []dns.EDNS0{
			&dns.EDNS0_EDE{
				InfoCode:  dns.ExtendedErrorCodeBlocked,
				ExtraText: extraText,
			},
		},
	}
	resp.Extra = append(resp.Extra, opt)
	return resp
}

func (h *Handler) orderedUpstreams() []string {
	if len(h.cfg.Upstreams) <= 1 {
		return h.cfg.Upstreams
	}
	now := time.Now()
	h.upMu.Lock()
	healthy := make([]string, 0, len(h.cfg.Upstreams))
	cooling := make([]string, 0, len(h.cfg.Upstreams))
	for _, up := range h.cfg.Upstreams {
		if until, bad := h.failUntil[up]; bad && now.Before(until) {
			cooling = append(cooling, up)
		} else {
			healthy = append(healthy, up)
		}
	}
	h.upMu.Unlock()
	return append(healthy, cooling...)
}

func (h *Handler) markUpstreamFailed(up string) {
	if len(h.cfg.Upstreams) <= 1 {
		return
	}
	h.upMu.Lock()
	h.failUntil[up] = time.Now().Add(upstreamCooldown)
	h.upMu.Unlock()
}

func (h *Handler) markUpstreamHealthy(up string) {
	if len(h.cfg.Upstreams) <= 1 {
		return
	}
	h.upMu.Lock()
	delete(h.failUntil, up)
	h.upMu.Unlock()
}

func (h *Handler) forward(network string, r *dns.Msg) (*dns.Msg, error) {
	useTCP := strings.HasPrefix(network, "tcp")
	var lastErr error
	for _, up := range h.orderedUpstreams() {
		client := h.udpClient
		if useTCP {
			client = h.tcpClient
		}
		resp, _, err := client.Exchange(r, up)
		if err == nil && resp != nil && resp.Truncated && !useTCP {
			resp, _, err = h.tcpClient.Exchange(r, up)
		}
		if err == nil && resp != nil {
			h.markUpstreamHealthy(up)
			return resp, nil
		}
		h.markUpstreamFailed(up)
		lastErr = err
	}
	return nil, fmt.Errorf("all upstreams failed: %w", lastErr)
}
