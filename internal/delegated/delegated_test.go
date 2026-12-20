package delegated

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestAllocatedBeatsSmallerReserved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "delegated")
	content := "ripencc|GB|ipv4|192.0.2.0|512|20100101|allocated|x\nripencc||ipv4|192.0.2.0|256|20200101|reserved|y\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tab := NewTable()
	if _, err := LoadFile(path, "ripencc", tab); err != nil {
		t.Fatal(err)
	}
	ip, _ := ipv4.ParseIPv4("192.0.2.1")
	idx := ipv4.Slash24Index(ip)
	if tab.Status(idx) != "allocated" || tab.CC(idx) != "GB" {
		t.Fatalf("status=%s cc=%s", tab.Status(idx), tab.CC(idx))
	}
	if tab.Date(idx) != "20100101" {
		t.Fatalf("date=%s", tab.Date(idx))
	}
	if !tab.Allocated(idx) {
		t.Fatal("expected allocated")
	}
}
