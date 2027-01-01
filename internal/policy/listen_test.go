package policy

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"

	"github.com/fromix-de/patchgate/internal/squidconf"
)

// TestMovedProxyAddress: an address set by gatectl becomes the setting, is
// not overwritten by the next change and does not restart Squid once more.
func TestMovedProxyAddress(t *testing.T) {
	applier, _, _, layout := newTestApplier(t)
	listen, restarts, saved := "192.0.2.10:3128", 0, 0
	applier.options = func() squidconf.Options { return squidconf.Options{Listen: listen} }
	applier.restart = func(context.Context, squidconf.Listener) error { restarts++; return nil }
	applier.UseListen(func(l string) error { listen = l; saved++; return nil })
	ctx := context.Background()
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(layout.ConfFile)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := restarts
	moved := strings.Replace(read(), "http_port 192.0.2.10:3128", gatectl.ListenMark+"\nhttp_port 198.51.100.1:3128", 1)
	if err := os.WriteFile(layout.ConfFile, []byte(moved), 0o640); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := applier.CheckListen(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if listen != "198.51.100.1:3128" || saved != 1 || restarts != before {
		t.Errorf("listen %s, saved %d times, %d restarts", listen, saved, restarts-before)
	}
	if text := read(); strings.Contains(text, gatectl.ListenMark) || !strings.Contains(text, "http_port 198.51.100.1:3128\n") {
		t.Errorf("file:\n%s", text)
	}
}

// TestUnsavedProxyAddress: when the setting can not be stored, rules can
// still be changed, and the address and its mark stay in the file.
func TestUnsavedProxyAddress(t *testing.T) {
	applier, _, _, layout := newTestApplier(t)
	tries := 0
	applier.options = func() squidconf.Options { return squidconf.Options{Listen: "192.0.2.10:3128"} }
	applier.UseListen(func(string) error { tries++; return errors.New("changed on disk") })
	ctx := context.Background()
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(layout.ConfFile)
	if err != nil {
		t.Fatal(err)
	}
	const moved = "\n" + gatectl.ListenMark + "\nhttp_port 198.51.100.1:3128\n"
	if err := os.WriteFile(layout.ConfFile, []byte(strings.Replace(string(data), "\nhttp_port 192.0.2.10:3128\n", moved, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := applier.Sync(ctx); err != nil {
		t.Fatalf("rule change refused: %v", err)
	}
	before := tries
	for range 3 {
		if err := applier.CheckListen(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if before != 1 || tries != before {
		t.Errorf("stored %d times, then %d times more", before, tries-before)
	}
	if data, _ = os.ReadFile(layout.ConfFile); strings.Count(string(data), moved) != 1 {
		t.Errorf("address or mark lost:\n%s", data)
	}
}
