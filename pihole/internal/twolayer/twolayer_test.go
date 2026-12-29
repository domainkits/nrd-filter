package twolayer

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func makeRawFilter(h Header, l1Fill, l2Fill byte) []byte {
	hdr, _ := json.Marshal(h)
	body := make([]byte, h.Layer1.Cells+(h.Layer2.Cells+7)/8)
	for i := uint64(0); i < h.Layer1.Cells; i++ {
		body[i] = l1Fill
	}
	for i := h.Layer1.Cells; i < uint64(len(body)); i++ {
		body[i] = l2Fill
	}
	var buf bytes.Buffer
	buf.Write(hdr)
	buf.WriteByte('\n')
	buf.Write(body)
	return buf.Bytes()
}

func TestParseRejectsDegenerateAndInvalidFilters(t *testing.T) {
	base := Header{
		WindowDays: 30,
		Built:      "2026-12-29 18:16 UTC",
		New:        100,
		Bits:       8,
		Layer1:     Layer{Seg: 8, Nseg: 2, Cells: 32},
		Layer2:     Layer{Seg: 8, Nseg: 2, Cells: 32},
	}

	// All-zero layer1 & layer2 must be rejected
	if _, err := Parse(makeRawFilter(base, 0x00, 0x00)); err == nil || !strings.Contains(err.Error(), "degenerate") {
		t.Fatalf("expected degenerate error for all-zero filter, got %v", err)
	}

	// All-0xFF layer1 must be rejected
	if _, err := Parse(makeRawFilter(base, 0xFF, 0xAA)); err == nil || !strings.Contains(err.Error(), "degenerate") {
		t.Fatalf("expected degenerate error for all-0xFF layer1, got %v", err)
	}

	// Non-constant layer1 but all-zero layer2 must be rejected
	raw := makeRawFilter(base, 0x00, 0x00)
	nl := bytes.IndexByte(raw, '\n')
	raw[nl+1] = 0x5A
	if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), "degenerate layer2") {
		t.Fatalf("expected degenerate layer2 error, got %v", err)
	}

	// Non-constant layer1 and mixed layer2 succeeds
	raw2 := makeRawFilter(base, 0x00, 0x55)
	nl2 := bytes.IndexByte(raw2, '\n')
	raw2[nl2+1] = 0x5A
	if _, err := Parse(raw2); err != nil {
		t.Fatalf("expected valid filter, got %v", err)
	}

	// Empty new=0 header must be rejected
	zeroNew := base
	zeroNew.New = 0
	raw3 := makeRawFilter(zeroNew, 0x00, 0x55)
	nl3 := bytes.IndexByte(raw3, '\n')
	raw3[nl3+1] = 0x5A
	if _, err := Parse(raw3); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty filter error, got %v", err)
	}
}
