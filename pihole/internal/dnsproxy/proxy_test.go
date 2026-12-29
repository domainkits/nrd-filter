package dnsproxy

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRegistrableDomain(t *testing.T) {
	cases := [][2]string{
		{"www.google.com.", "google.com"},
		{"a.b.evil.co.uk", "evil.co.uk"},
		{"user.github.io", "github.io"},
		{"login.phish-2026.xyz", "phish-2026.xyz"},
		{"xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		// Newly delegated TLDs not yet in embedded PSL (e.g. .web) must still be checked!
		{"brand.web", "brand.web"},
		{"sub.login.brand.web", "brand.web"},
		{"launch.futuregtld", "launch.futuregtld"},
		// All 14 fixed local/private suffixes + IPs + public suffix itself must return ""
		{"printer.local", ""},
		{"box.lan", ""},
		{"nas.home", ""},
		{"svc.internal", ""},
		{"host.localdomain", ""},
		{"app.test", ""},
		{"foo.example", ""},
		{"bar.invalid", ""},
		{"a.localhost", ""},
		{"int.corp", ""},
		{"portal.intranet", ""},
		{"svc.private", ""},
		{"db.docker", ""},
		{"1.0.0.127.in-addr.arpa", ""},
		{"router.home.arpa", ""},
		{"localhost", ""},
		{"192.168.1.1", ""},
		{"gob.mx", ""}, // public suffix itself
	}
	for _, tc := range cases {
		if got := RegistrableDomain(tc[0]); got != tc[1] {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
}

func TestUDPTruncationAndTCPFullReply(t *testing.T) {
	// Mock upstream that returns a ~2000-byte TXT response over TCP (and TC=1 over UDP)
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLN, err := net.Listen("tcp", udpPC.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	makeBigTXT := func(r *dns.Msg, tcp bool) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		if !tcp {
			m.Truncated = true
			return m
		}
		for i := 0; i < 12; i++ {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: []string{strings.Repeat("v=spf1-include-large-record-segment-", 5)},
			})
		}
		return m
	}

	upUDP := &dns.Server{
		PacketConn: udpPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			_ = w.WriteMsg(makeBigTXT(r, false))
		}),
	}
	upTCP := &dns.Server{
		Listener: tcpLN,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			_ = w.WriteMsg(makeBigTXT(r, true))
		}),
	}
	go upUDP.ActivateAndServe()
	go upTCP.ActivateAndServe()
	defer upUDP.Shutdown()
	defer upTCP.Shutdown()

	h := NewHandler(Config{Upstreams: []string{udpPC.LocalAddr().String()}}, nil, nil)
	pUDPPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pTCPLN, err := net.Listen("tcp", pUDPPC.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	pUDP := &dns.Server{PacketConn: pUDPPC, Handler: h}
	pTCP := &dns.Server{Listener: pTCPLN, Handler: h}
	go pUDP.ActivateAndServe()
	go pTCP.ActivateAndServe()
	defer pUDP.Shutdown()
	defer pTCP.Shutdown()

	proxyAddr := pUDPPC.LocalAddr().String()

	rawUDP := func(q *dns.Msg) (*dns.Msg, int) {
		t.Helper()
		wireQ, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("udp", proxyAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(wireQ); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return resp, n
	}

	// 1. UDP client without EDNS0 (512-byte limit) must get TC=1 and raw wire size <= 512
	q512 := new(dns.Msg)
	q512.SetQuestion("bigtxt.example.com.", dns.TypeTXT)
	r512, wireLen512 := rawUDP(q512)
	if !r512.Truncated || wireLen512 > 512 {
		t.Fatalf("expected TC=1 and wire len<=512, got TC=%v len=%d", r512.Truncated, wireLen512)
	}

	// 2. UDP client with EDNS0 1232-byte limit must get TC=1 and raw wire size <= 1232
	q1232 := new(dns.Msg)
	q1232.SetQuestion("bigtxt.example.com.", dns.TypeTXT)
	q1232.SetEdns0(1232, false)
	r1232, wireLen1232 := rawUDP(q1232)
	if !r1232.Truncated || wireLen1232 > 1232 {
		t.Fatalf("expected TC=1 and wire len<=1232, got TC=%v len=%d", r1232.Truncated, wireLen1232)
	}

	// 3. TCP retry must return all 12 TXT records without truncation
	cTCP := &dns.Client{Net: "tcp"}
	rTCP, _, err := cTCP.Exchange(q1232, proxyAddr)
	if err != nil {
		t.Fatalf("TCP query failed: %v", err)
	}
	if rTCP.Truncated || len(rTCP.Answer) != 12 {
		t.Fatalf("expected full 12 TXT records over TCP, got TC=%v count=%d", rTCP.Truncated, len(rTCP.Answer))
	}
}

type noopChecker struct{}

func (noopChecker) Check(_ context.Context, _ string) (bool, uint16) { return false, 30 }

func TestUpstreamCooldownSkipsDeadPrimary(t *testing.T) {
	// Healthy secondary mock upstream
	goodPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goodSrv := &dns.Server{
		PacketConn: goodPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			})
			_ = w.WriteMsg(m)
		}),
	}
	go goodSrv.ActivateAndServe()
	defer goodSrv.Shutdown()

	// Dead primary: bound UDP socket that never replies
	deadPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer deadPC.Close()

	h := NewHandler(Config{
		Upstreams: []string{deadPC.LocalAddr().String(), goodPC.LocalAddr().String()},
		Timeout:   250 * time.Millisecond,
	}, noopChecker{}, nil)

	pPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pSrv := &dns.Server{PacketConn: pPC, Handler: h}
	go pSrv.ActivateAndServe()
	defer pSrv.Shutdown()

	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// First query times out on primary (~250ms) and fails over to secondary
	if _, _, err := c.Exchange(q, pPC.LocalAddr().String()); err != nil {
		t.Fatalf("first query failed: %v", err)
	}

	// Second query must skip dead primary via cooldown and return immediately (<100ms)
	t0 := time.Now()
	resp, _, err := c.Exchange(q, pPC.LocalAddr().String())
	dt := time.Since(t0)
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("second query failed: err=%v resp=%v", err, resp)
	}
	if dt > 120*time.Millisecond {
		t.Fatalf("expected cooldown to skip dead primary quickly, took %s", dt)
	}
}
