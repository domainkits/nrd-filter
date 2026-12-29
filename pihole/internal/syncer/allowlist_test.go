package syncer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllowlistBOMWildcardAdblockIDNAndDeletion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.txt")

	// UTF-8 BOM on first line + wildcard + adblock + Unicode IDN + inline comment
	content := "\uFEFFbom-first.xyz\r\n*.wild-test.xyz\r\n||adblock-test.xyz^\r\nmünchen-test.de # comment\r\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	store := NewAllowlistStore(path, []string{"inline-keep.xyz"}, nil)
	al := store.Allowlist()

	for _, dom := range []string{
		"bom-first.xyz",
		"sub.bom-first.xyz",
		"wild-test.xyz",
		"sub.wild-test.xyz",
		"adblock-test.xyz",
		"sub.adblock-test.xyz",
		"xn--mnchen-test-thb.de",
		"sub.xn--mnchen-test-thb.de",
		"inline-keep.xyz",
	} {
		if !al.Allowed(dom) {
			t.Errorf("expected %q to be allowed", dom)
		}
	}

	// Deleting the file must drop file entries while preserving inline entries
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	store.Reload()
	al2 := store.Allowlist()
	if al2.Allowed("bom-first.xyz") || al2.Allowed("wild-test.xyz") {
		t.Fatal("expected deleted file entries to be cleared after Reload")
	}
	if !al2.Allowed("inline-keep.xyz") {
		t.Fatal("expected inline allowlist entry to remain after file deletion")
	}
}
