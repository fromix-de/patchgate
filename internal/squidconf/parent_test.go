package squidconf

import (
	"errors"
	"strings"
	"testing"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestRenderParent(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	options := Options{Listen: "3128", TLSPortName: "sg_bump", Bump: testBump()}
	files, err := Render(store.Policy{}, layout, options)
	if err != nil {
		t.Fatal(err)
	}
	if conf := string(files[layout.ConfFile]); strings.Contains(conf, "cache_peer") || strings.Contains(conf, "never_direct") {
		t.Fatalf("parent lines without parent:\n%s", conf)
	}

	options.Parent = config.ParentProxy{Address: "proxy.example.org", Port: 8080, Username: "svc", Password: "s3cr:et",
		Direct: []string{"wsus.example.local", ".intern.example", "10.0.0.0/8", "192.0.2.7", "wsus.example.local"}}
	files, err = Render(store.Policy{}, layout, options)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	peer := lineIndex(conf, "cache_peer proxy.example.org parent 8080 0 no-query no-digest default name=sg_parent login=svc:s3cr:et")
	domains := lineIndex(conf, "always_direct allow sg_direct_domains")
	networks := lineIndex(conf, "always_direct allow sg_direct_networks")
	never := lineIndex(conf, "never_direct allow all")
	if peer < 0 || domains < 0 || networks < 0 || never < 0 || !(peer < domains && domains < networks && networks < never) {
		t.Fatalf("parent lines missing or out of order:\n%s", conf)
	}
	if got := string(files["/w/sg_direct_domains.txt"]); got != ".intern.example\n.wsus.example.local\n" {
		t.Errorf("domains = %q", got)
	}
	if got := string(files["/w/sg_direct_networks.txt"]); got != "10.0.0.0/8\n192.0.2.7/32\n" {
		t.Errorf("networks = %q", got)
	}
	for name := range files {
		if name != layout.ConfFile && !managedFilePattern.MatchString(name[len("/w/"):]) {
			t.Errorf("file %s is not managed", name)
		}
	}

	options.Parent = config.ParentProxy{Address: "proxy.example.org", Port: 3128, Username: "a b", Password: "x"}
	if _, err := Render(store.Policy{}, layout, options); !errors.Is(err, ErrUnsafeValue) {
		t.Errorf("unsafe login: err = %v", err)
	}
}
