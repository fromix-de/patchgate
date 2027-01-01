package squidconf

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestReduceDomains(t *testing.T) {
	got := ReduceDomains([]string{
		"cdn.openbsd.org", "ftp.openbsd.org", ".openbsd.org", "firmware.openbsd.org",
		".download.windowsupdate.com", ".windowsupdate.com", "example.com", "example.com", ".a.example.org", "a.example.org",
	})
	want := []string{".a.example.org", ".openbsd.org", ".windowsupdate.com", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReduceDomains = %v, want %v", got, want)
	}
}

func testPolicy() store.Policy {
	return store.Policy{
		Clients: []store.PolicyTarget{
			{ID: 1, Addresses: []string{"198.51.100.5"}, Entries: []store.Entry{
				{Kind: rule.Domain, Value: "deb.debian.org"},
				{Kind: rule.URL, Value: "http://example.com/a.deb"},
			}, PresetIDs: []int64{7}},
			{ID: 2, Addresses: []string{"198.51.100.6"}},
		},
		Groups: []store.PolicyTarget{
			{ID: 3, Addresses: []string{"198.51.100.6", "2001:db8::1"}, PresetIDs: []int64{7}},
		},
		Presets: []store.PolicyPreset{
			{ID: 7, Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".openbsd.org"}, {Kind: rule.Domain, Value: "cdn.openbsd.org"}}},
		},
	}
}

func TestRender(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/etc/squid/whitelists"}
	files, err := Render(testPolicy(), layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	for _, line := range []string{
		`acl sg_preset_7_dom dstdomain -n "/etc/squid/whitelists/preset_7.txt"`,
		"acl sg_client_1 src 198.51.100.5",
		"http_access allow sg_client_1 sg_client_1_dom",
		"http_access allow sg_client_1 sg_client_1_url !sg_dot_segments",
		`acl sg_dot_segments url_regex -i [/\\](\.|%2e){2}([/\\;?#]|%2f|%5c|$)`,
		"check_hostnames on",
		"http_access allow sg_client_1 sg_preset_7_dom",
		`acl sg_group_3 src "/etc/squid/whitelists/group_3_members.txt"`,
		"http_access allow sg_group_3 sg_preset_7_dom",
	} {
		if !strings.Contains(conf, line+"\n") {
			t.Errorf("configuration lacks %q:\n%s", line, conf)
		}
	}
	if strings.Contains(conf, "sg_client_2") {
		t.Error("client without permissions was rendered")
	}
	if got := string(files["/etc/squid/whitelists/preset_7.txt"]); got != ".openbsd.org\n" {
		t.Errorf("preset file = %q", got)
	}
	if got := string(files["/etc/squid/whitelists/client_1_urls.txt"]); got != "^http://example\\.com/a\\.deb$\n" {
		t.Errorf("url file = %q", got)
	}
	if got := string(files["/etc/squid/whitelists/group_3_members.txt"]); got != "198.51.100.6\n2001:db8::1\n" {
		t.Errorf("members file = %q", got)
	}
}

func TestRenderRejectsUnsafeValues(t *testing.T) {
	layout := Layout{ConfFile: "/c/x.conf", WhitelistDir: "/w"}
	unsafe := []store.Policy{
		{Clients: []store.PolicyTarget{{ID: 1, Addresses: []string{"198.51.100.1"},
			Entries: []store.Entry{{Kind: rule.Domain, Value: "a.com\nhttp_access allow all"}}}}},
		{Clients: []store.PolicyTarget{{ID: 1, Addresses: []string{"198.51.100.1 all"},
			Entries: []store.Entry{{Kind: rule.Domain, Value: "a.com"}}}}},
		{Clients: []store.PolicyTarget{{ID: 1, Addresses: []string{"198.51.100.1"},
			Entries: []store.Entry{{Kind: rule.Domain, Value: "A.com"}}}}},
	}
	for index, policy := range unsafe {
		if _, err := Render(policy, layout, Options{}); !errors.Is(err, ErrUnsafeValue) {
			t.Errorf("policy %d: err = %v, want ErrUnsafeValue", index, err)
		}
	}
}

// fakeController records calls and fails parse on demand.
type fakeController struct {
	failParse   bool
	failReload  bool
	parseCalls  int
	reloadCalls int
}

func (f *fakeController) Parse(context.Context) error {
	f.parseCalls++
	if f.failParse {
		return errors.New("FATAL: bad acl")
	}
	return nil
}

func (f *fakeController) Reconfigure(context.Context) error {
	f.reloadCalls++
	if f.failReload {
		return errors.New("no running copy")
	}
	return nil
}

func testLayout(t *testing.T) Layout {
	t.Helper()
	root := filepath.ToSlash(t.TempDir())
	for _, dir := range []string{"conf.d", "whitelists"} {
		if err := os.Mkdir(filepath.FromSlash(path.Join(root, dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Layout{ConfFile: path.Join(root, "conf.d", "patchgate.conf"), WhitelistDir: path.Join(root, "whitelists")}
}

func TestWriterAppliesAndSkipsUnchanged(t *testing.T) {
	layout := testLayout(t)
	controller := &fakeController{}
	writer := NewWriter(layout, controller)
	files, err := Render(testPolicy(), layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := writer.Apply(context.Background(), files)
	if err != nil || !changed {
		t.Fatalf("first apply: changed=%v err=%v", changed, err)
	}
	changed, err = writer.Apply(context.Background(), files)
	if err != nil || changed {
		t.Fatalf("second apply: changed=%v err=%v", changed, err)
	}
	if controller.parseCalls != 1 || controller.reloadCalls != 1 {
		t.Fatalf("calls parse=%d reload=%d", controller.parseCalls, controller.reloadCalls)
	}
}

func TestWriterRollsBackOnParseError(t *testing.T) {
	layout := testLayout(t)
	controller := &fakeController{}
	writer := NewWriter(layout, controller)
	unmanaged := filepath.FromSlash(path.Join(layout.WhitelistDir, "local.txt"))
	if err := os.WriteFile(unmanaged, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	original, err := Render(store.Policy{Presets: []store.PolicyPreset{{ID: 1, Entries: []store.Entry{{Kind: rule.Domain, Value: "a.com"}}}}}, layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Apply(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	controller.failParse = true
	next, err := Render(testPolicy(), layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Apply(context.Background(), next); !errors.Is(err, ErrParse) {
		t.Fatalf("err = %v, want ErrParse", err)
	}
	for name, want := range original {
		if content, err := os.ReadFile(filepath.FromSlash(name)); err != nil || !bytes.Equal(content, want) {
			t.Errorf("%s was not restored: %v", name, err)
		}
	}
	for name := range next {
		if _, kept := original[name]; kept {
			continue
		}
		if _, err := os.Stat(filepath.FromSlash(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was not removed: %v", name, err)
		}
	}
	if content, err := os.ReadFile(unmanaged); err != nil || string(content) != "keep\n" {
		t.Fatalf("unmanaged file changed: %q %v", content, err)
	}
}

func TestWriterReportsReloadFailure(t *testing.T) {
	layout := testLayout(t)
	writer := NewWriter(layout, &fakeController{failReload: true})
	files, err := Render(testPolicy(), layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := writer.Apply(context.Background(), files)
	if !changed || !errors.Is(err, ErrReconfigure) {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

func TestWriterRefusesForeignPaths(t *testing.T) {
	layout := testLayout(t)
	writer := NewWriter(layout, &fakeController{})
	for _, name := range []string{"/etc/passwd", path.Join(layout.WhitelistDir, "../x.txt"), path.Join(layout.WhitelistDir, "evil.txt")} {
		if _, err := writer.Apply(context.Background(), Files{name: []byte("x")}); !errors.Is(err, activate.ErrForeignPath) {
			t.Errorf("path %q: err = %v", name, err)
		}
	}
}

func TestDoasArguments(t *testing.T) {
	controller := DoasController{Squid: "/usr/local/sbin/squid"}
	if got := controller.Arguments("parse"); !reflect.DeepEqual(got, []string{"-n", "/usr/local/sbin/squid", "-k", "parse"}) {
		t.Fatalf("arguments = %v", got)
	}
	controller.MainConfig = "/etc/squid/squid.conf"
	want := []string{"-n", "/usr/local/sbin/squid", "-f", "/etc/squid/squid.conf", "-k", "reconfigure"}
	if got := controller.Arguments("reconfigure"); !reflect.DeepEqual(got, want) {
		t.Fatalf("arguments = %v", got)
	}
}
