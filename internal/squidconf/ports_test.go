package squidconf

import (
	"strings"
	"testing"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestOutgoing(t *testing.T) {
	web := []store.Port{{Port: 443, Protocol: rule.ProtocolHTTPS}, {Port: 80, Protocol: rule.ProtocolHTTP}}
	own := []store.PolicyTarget{{Entries: []store.Entry{{Override: rule.Override{Port: 8443, Protocol: rule.ProtocolHTTPS}}, {}}}}
	parent := config.ParentProxy{Address: "192.0.2.1", Port: 3128}
	direct := parent
	direct.Direct = []string{"example.org"}
	for name, c := range map[string]struct {
		policy store.Policy
		parent config.ParentProxy
		want   string
		hosts  string
	}{
		"table":       {store.Policy{Ports: web}, config.ParentProxy{}, "80, 443", ""},
		"ftp":         {store.Policy{Ports: append([]store.Port{{Port: 21, Protocol: rule.ProtocolFTP}}, web...)}, config.ParentProxy{}, "21, 80, 443, 1024:65535", ""},
		"rule port":   {store.Policy{Ports: web, Groups: own, Clients: own}, config.ParentProxy{}, "80, 443, 8443", ""},
		"parent only": {store.Policy{Ports: web, Groups: own}, parent, "3128", "192.0.2.1"},
		"by name":     {store.Policy{Ports: web}, config.ParentProxy{Address: "proxy.example.org", Port: 3128}, "3128", ""},
		"with direct": {store.Policy{Ports: web}, direct, "80, 443, 3128", ""},
		"none":        {store.Policy{}, config.ParentProxy{}, "", ""},
	} {
		got := Outgoing(c.policy, c.parent)
		if got.Ports != c.want || strings.Join(got.Hosts, ",") != c.hosts || got.Any != (c.hosts == "") {
			t.Errorf("%s: %+v, want %q %q", name, got, c.hosts, c.want)
		}
	}
}
