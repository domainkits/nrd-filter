// Package twolayer reads the two-layer new-domain filter: a fingerprint table that
// every new domain matches, followed by a one-bit correction table that clears the
// known old domains the first table matches by chance.
package twolayer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

// Layer describes one table: Nseg+2 segments of Seg cells each.
type Layer struct {
	Seg   uint64 `json:"seg"`
	Nseg  uint64 `json:"nseg"`
	Cells uint64 `json:"cells"`
}

// Header is the JSON line at the start of the file.
type Header struct {
	WindowDays uint16 `json:"window_days"`
	Built      string `json:"built"`
	New        uint64 `json:"new"`
	Bits       int    `json:"bits"`
	Layer1     Layer  `json:"layer1"`
	Layer2     Layer  `json:"layer2"`
}

// Filter is a read-only in-memory two-layer filter safe for concurrent reads.
type Filter struct {
	Header Header
	body   []byte // layer 1 (one byte per cell), then layer 2 (one bit per cell, low bit first)
}

// Parse decodes and structurally validates a two-layer filter.
// The returned Filter keeps a reference to raw.
func Parse(raw []byte) (*Filter, error) {
	nl := bytes.IndexByte(raw, '\n')
	if nl < 0 {
		return nil, errors.New("twolayer: missing header line")
	}
	var h Header
	if err := json.Unmarshal(raw[:nl], &h); err != nil {
		return nil, fmt.Errorf("twolayer: bad header: %w", err)
	}
	if h.Bits != 8 {
		return nil, fmt.Errorf("twolayer: %d-bit fingerprints are not supported", h.Bits)
	}
	if h.WindowDays == 0 {
		return nil, errors.New("twolayer: missing window_days in header")
	}
	if h.New == 0 {
		return nil, errors.New("twolayer: empty filter (new=0)")
	}
	for _, l := range []Layer{h.Layer1, h.Layer2} {
		if l.Seg == 0 || l.Seg&(l.Seg-1) != 0 || l.Seg > 1<<20 || l.Nseg == 0 || l.Nseg >= 1<<32 || l.Cells != (l.Nseg+2)*l.Seg {
			return nil, errors.New("twolayer: bad layer geometry")
		}
	}
	body := raw[nl+1:]
	if want := h.Layer1.Cells + (h.Layer2.Cells+7)/8; uint64(len(body)) != want {
		return nil, fmt.Errorf("twolayer: body is %d bytes, header says %d", len(body), want)
	}

	// Reject degenerate payloads (all-zero or constant-byte layer1, or empty/all-ones layer2).
	l1 := body[:h.Layer1.Cells]
	l2 := body[h.Layer1.Cells:]
	if isConstantBytes(l1) {
		return nil, errors.New("twolayer: degenerate layer1 (all bytes identical)")
	}
	l2Fill := bitFillRatio(l2, h.Layer2.Cells)
	if l2Fill <= 0.0 || l2Fill >= 1.0 {
		return nil, fmt.Errorf("twolayer: degenerate layer2 (bit fill ratio %.4f)", l2Fill)
	}

	return &Filter{Header: h, body: body}, nil
}

func isConstantBytes(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	first := b[0]
	for _, v := range b[1:] {
		if v != first {
			return false
		}
	}
	return true
}

func bitFillRatio(b []byte, totalBits uint64) float64 {
	if totalBits == 0 || len(b) == 0 {
		return 0
	}
	var set uint64
	fullBytes := int(totalBits / 8)
	i := 0
	for ; i+8 <= fullBytes; i += 8 {
		set += uint64(bits.OnesCount64(binary.LittleEndian.Uint64(b[i : i+8])))
	}
	for ; i < fullBytes; i++ {
		set += uint64(bits.OnesCount8(b[i]))
	}
	if rem := totalBits % 8; rem > 0 && fullBytes < len(b) {
		mask := byte((1 << rem) - 1)
		set += uint64(bits.OnesCount8(b[fullBytes] & mask))
	}
	return float64(set) / float64(totalBits)
}

// siphash is SipHash-2-4 with an all-zero key.
func siphash(b []byte) uint64 {
	v0, v1, v2, v3 := uint64(0x736f6d6570736575), uint64(0x646f72616e646f6d), uint64(0x6c7967656e657261), uint64(0x7465646279746573)
	round := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13) ^ v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16) ^ v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21) ^ v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17) ^ v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(b)
	for ; len(b) >= 8; b = b[8:] {
		m := binary.LittleEndian.Uint64(b)
		v3 ^= m
		round()
		round()
		v0 ^= m
	}
	var last [8]byte
	copy(last[:], b)
	last[7] = byte(n)
	m := binary.LittleEndian.Uint64(last[:])
	v3 ^= m
	round()
	round()
	v0 ^= m
	v2 ^= 0xff
	round()
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}

// cells returns the three cells a hash maps to, one in each of three neighbouring segments.
func (l Layer) cells(h uint64) [3]uint64 {
	first := (h >> 32) * l.Nseg >> 32
	mix := h * 0x9E3779B97F4A7C15
	mask := l.Seg - 1
	return [3]uint64{
		first*l.Seg + (mix & mask),
		(first+1)*l.Seg + (mix >> 22 & mask),
		(first+2)*l.Seg + (mix >> 44 & mask),
	}
}

// Contains reports whether domain is in the new-domain window.
func (f *Filter) Contains(domain string) bool {
	if f == nil {
		return false
	}
	h := siphash([]byte(strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")))
	c := f.Header.Layer1.cells(h)
	if f.body[c[0]]^f.body[c[1]]^f.body[c[2]] != byte((h^h>>29)*0xBF58476D1CE4E5B9>>56) {
		return false // layer 1 does not match: not new
	}
	base := f.Header.Layer1.Cells
	var odd byte
	for _, x := range f.Header.Layer2.cells((h ^ h>>31) * 0x94D049BB133111EB) {
		odd ^= f.body[base+x/8] >> (x % 8)
	}
	return odd&1 == 1 // layer 2: odd is new, even is a known old domain
}
