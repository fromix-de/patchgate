package squidconf

import (
	"errors"
	"strings"
	"testing"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func tlsPolicy() store.Policy {
	return store.Policy{
		Clients: []store.PolicyTarget{
			{ID: 1, Addresses: []string{"203.0.113.5"}, TLSMode: store.TLSBump, Entries: []store.Entry{
				{Kind: rule.Domain, Value: "deb.debian.org"},
				{Kind: rule.Prefix, Value: "https://github.com/acme/"},
				{Kind: rule.URL, Value: "https://files.example.org:8443/a.zip"},
				{Kind: rule.Domain, Value: "ftps.example.org", Override: rule.Override{Port: 990, Protocol: rule.ProtocolTunnel}},
				{Kind: rule.Domain, Value: "api.example.org", Override: rule.Override{Port: 8443, Protocol: rule.ProtocolHTTPS}},
			}, PresetIDs: []int64{7}},
		},
		Groups: []store.PolicyTarget{
			{ID: 3, Addresses: []string{"203.0.113.6", "203.0.113.7"}, TLSBump: true},
		},
		Presets: []store.PolicyPreset{
			{ID: 7, NoBump: true, Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".bank.example"}}},
		},
		Ports: []store.Port{
			{Port: 80, Protocol: rule.ProtocolHTTP}, {Port: 443, Protocol: rule.ProtocolHTTPS},
			{Port: 21, Protocol: rule.ProtocolFTP}, {Port: 22, Protocol: rule.ProtocolTunnel},
		},
		TLSExceptions: []store.Entry{{Kind: rule.Wildcard, Value: ".pinned.example"}},
	}
}

// lineIndex returns the position of a complete line in conf or -1.
func lineIndex(conf, line string) int {
	return strings.Index("\n"+conf, "\n"+line+"\n")
}

func TestRenderTLS(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	files, err := Render(tlsPolicy(), layout, Options{TLSInspection: true, TLSPortName: "sg_bump"})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	ordered := []string{
		"acl sg_ports_tunnel port 22",
		"acl sg_ports_connect port 443 22",
		"acl sg_port_443 port 443",
		"acl sg_port_990 port 990",
		"acl sg_port_8443 port 8443",
		`acl sg_client_1_bump_443 dstdomain -n "/w/client_1_bump_443.txt"`,
		"acl sg_tls_port myportname sg_bump",
		`acl sg_tls_bump_src src "/w/tls_bump_src.txt"`,
		`acl sg_tls_nobump dstdomain -n "/w/tls_nobump.txt"`,
		"ssl_bump splice sg_tls_step1 sg_client_1 sg_client_1_port_990_tunnel sg_port_990",
		"ssl_bump splice sg_tls_step1 sg_ports_tunnel",
		"ssl_bump peek sg_tls_step1",
		"ssl_bump stare sg_tls_step2 sg_client_1 sg_client_1_bump_443 sg_port_443",
		"ssl_bump stare sg_tls_step2 sg_client_1 sg_client_1_bump_8443 sg_port_8443",
		"ssl_bump splice sg_tls_step2 sg_tls_nobump",
		"ssl_bump splice sg_tls_step2 sg_client_1 sg_preset_7_dom",
		"ssl_bump stare sg_tls_step2 sg_tls_bump_src sg_ports_https",
		"ssl_bump stare sg_tls_step2 sg_tls_bump_src sg_client_1 sg_client_1_port_8443_https sg_port_8443",
		"ssl_bump splice sg_tls_step2",
		"ssl_bump bump sg_tls_step3",
		"on_unsupported_protocol respond all",
		"http_access allow sg_client_1 sg_client_1_url !sg_dot_segments",
		"http_access allow sg_connect sg_tls_port sg_client_1 sg_client_1_bump_443 sg_port_443",
		"http_access allow sg_connect sg_client_1 sg_client_1_port_990_tunnel sg_port_990",
		"http_access allow sg_proto_https sg_client_1 sg_client_1_port_8443_https sg_port_8443",
		"http_access deny sg_connect !sg_ports_connect",
		"http_access deny sg_proto_http !sg_ports_http",
		"http_access deny sg_proto_ftp !sg_ports_ftp",
		"http_access deny sg_proto_https !sg_ports_https",
		"http_access deny !sg_connect !sg_proto_http !sg_proto_https !sg_proto_ftp",
		"http_access allow sg_client_1 sg_client_1_dom",
		"http_access allow sg_client_1 sg_preset_7_dom",
	}
	last := -1
	for _, line := range ordered {
		position := lineIndex(conf, line)
		if position < 0 {
			t.Errorf("configuration lacks %q", line)
			continue
		}
		if position < last {
			t.Errorf("%q is out of order", line)
		}
		last = position
	}
	if t.Failed() {
		t.Log(conf)
	}
	for file, want := range map[string]string{
		"/w/tls_bump_src.txt":             "203.0.113.5\n203.0.113.6\n203.0.113.7\n",
		"/w/tls_nobump.txt":               ".pinned.example\n",
		"/w/client_1_bump_443.txt":        "github.com\n",
		"/w/client_1_bump_8443.txt":       "files.example.org\n",
		"/w/client_1_urls.txt":            `^https://files\.example\.org:8443/a\.zip$` + "\n" + `^https://github\.com/acme/` + "\n",
		"/w/client_1_port_990_tunnel.txt": "ftps.example.org\n",
	} {
		if got := string(files[file]); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}
	for name := range files {
		base := name[strings.LastIndex(name, "/")+1:]
		if name != layout.ConfFile && !managedFilePattern.MatchString(base) {
			t.Errorf("writer would refuse %s", name)
		}
	}
}

func TestRenderWithoutTLS(t *testing.T) {
	layout := Layout{ConfFile: "/c/x.conf", WhitelistDir: "/w"}
	files, err := Render(tlsPolicy(), layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	for _, forbidden := range []string{"ssl_bump", "sg_tls_", "on_unsupported_protocol", "_bump_443"} {
		if strings.Contains(conf, forbidden) {
			t.Errorf("TLS disabled but configuration contains %q", forbidden)
		}
	}
	// https URL rules stay in the url_regex ACL; without decryption they never match.
	if lineIndex(conf, "http_access allow sg_connect sg_client_1 sg_client_1_port_990_tunnel sg_port_990") < 0 {
		t.Error("tunnel override missing")
	}
}

func TestRenderEmptyPortTableDeniesAll(t *testing.T) {
	layout := Layout{ConfFile: "/c/x.conf", WhitelistDir: "/w"}
	files, err := Render(store.Policy{}, layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	for _, line := range []string{"http_access deny sg_connect", "http_access deny sg_proto_http", "http_access deny sg_proto_https", "http_access deny sg_proto_ftp"} {
		if lineIndex(conf, line) < 0 {
			t.Errorf("missing %q", line)
		}
	}
}

func TestRenderTLSRejectsUnsafeValues(t *testing.T) {
	layout := Layout{ConfFile: "/c/x.conf", WhitelistDir: "/w"}
	if _, err := Render(store.Policy{}, layout, Options{TLSInspection: true, TLSPortName: "a b"}); !errors.Is(err, ErrUnsafeValue) {
		t.Errorf("port name: %v", err)
	}
	bad := []store.Policy{
		{Ports: []store.Port{{Port: 70000, Protocol: rule.ProtocolHTTP}}},
		{Ports: []store.Port{{Port: 80, Protocol: "gopher"}}},
		{TLSExceptions: []store.Entry{{Kind: rule.URL, Value: "https://a.example/"}}},
		{Clients: []store.PolicyTarget{{ID: 1, Addresses: []string{"203.0.113.1"}, Entries: []store.Entry{
			{Kind: rule.URL, Value: "https://a.example/", Override: rule.Override{Port: 443, Protocol: rule.ProtocolHTTPS}}}}}},
		{Clients: []store.PolicyTarget{{ID: 1, Addresses: []string{"203.0.113.1"}, Entries: []store.Entry{
			{Kind: rule.Domain, Value: "a.example", Override: rule.Override{Port: 443, Protocol: "x"}}}}}},
		{Clients: []store.PolicyTarget{{ID: 1, TLSMode: store.TLSBump, Addresses: []string{"203.0.113.1 all"}}}},
	}
	for index, policy := range bad {
		if _, err := Render(policy, layout, Options{TLSInspection: true, TLSPortName: "sg_bump"}); !errors.Is(err, ErrUnsafeValue) {
			t.Errorf("policy %d: err = %v", index, err)
		}
	}
}

func TestRenderDestinationBump(t *testing.T) {
	policy := store.Policy{
		Clients: []store.PolicyTarget{
			{ID: 1, Addresses: []string{"203.0.113.5"}, TLSMode: store.TLSInherit, Entries: []store.Entry{
				{Kind: rule.Domain, Value: "secure.example", TLSBump: true},
				{Kind: rule.Domain, Value: "api.example", TLSBump: true, Override: rule.Override{Port: 8443, Protocol: rule.ProtocolHTTPS}},
				{Kind: rule.Domain, Value: "plain.example"},
			}},
			{ID: 2, Addresses: []string{"203.0.113.9"}, TLSMode: store.TLSSplice},
		},
		Groups: []store.PolicyTarget{
			{ID: 3, Addresses: []string{"203.0.113.5", "203.0.113.9"}, PresetIDs: []int64{7, 9}},
		},
		Presets: []store.PolicyPreset{
			{ID: 7, NoBump: true, Entries: []store.Entry{{Kind: rule.Domain, Value: "bank.example"}}},
			{ID: 9, ForceBump: true, Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".inspect.example"}}},
		},
		Ports: []store.Port{
			{Port: 443, Protocol: rule.ProtocolHTTPS}, {Port: 22, Protocol: rule.ProtocolTunnel},
		},
		TLSExceptions: []store.Entry{{Kind: rule.Wildcard, Value: ".pinned.example"}},
	}
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	files, err := Render(policy, layout, Options{TLSInspection: true, TLSPortName: "sg_bump"})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	// "Never" wins: tunnel ports, exceptions, never-presets and never-hosts
	// are spliced before any destination is stared at.
	splices := []string{
		"ssl_bump splice sg_tls_step1 sg_ports_tunnel",
		"ssl_bump splice sg_tls_step2 sg_tls_nobump",
		"ssl_bump splice sg_tls_step2 sg_group_3 sg_preset_7_dom",
		"ssl_bump splice sg_tls_step2 sg_tls_never_src",
	}
	stares := []string{
		"ssl_bump stare sg_tls_step2 sg_client_1 sg_client_1_tlsbump sg_ports_https",
		"ssl_bump stare sg_tls_step2 sg_client_1 sg_client_1_tlsbump_8443 sg_port_8443",
		"ssl_bump stare sg_tls_step2 sg_group_3 sg_preset_9_dom sg_ports_https",
	}
	last := -1
	for _, line := range splices {
		position := lineIndex(conf, line)
		if position < last {
			t.Errorf("%q missing or out of order", line)
		}
		last = position
	}
	end := lineIndex(conf, "ssl_bump splice sg_tls_step2")
	for _, line := range stares {
		position := lineIndex(conf, line)
		if position < last || position > end {
			t.Errorf("%q missing or not between the never lines and the final splice", line)
		}
	}
	for file, want := range map[string]string{
		"/w/tls_never_src.txt":         "203.0.113.9\n",
		"/w/client_1_tlsbump.txt":      "secure.example\n",
		"/w/client_1_tlsbump_8443.txt": "api.example\n",
	} {
		if got := string(files[file]); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}
	if t.Failed() {
		t.Log(conf)
	}
	for name := range files {
		base := name[strings.LastIndex(name, "/")+1:]
		if name != layout.ConfFile && !managedFilePattern.MatchString(base) {
			t.Errorf("writer would refuse %s", name)
		}
	}

	files, err = Render(policy, layout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if conf := string(files[layout.ConfFile]); strings.Contains(conf, "tlsbump") || strings.Contains(conf, "ssl_bump") {
		t.Errorf("destination bump without TLS inspection:\n%s", conf)
	}

	policy.Clients[0].Entries = []store.Entry{{Kind: rule.URL, Value: "https://a.example/x", TLSBump: true}}
	if _, err := Render(policy, layout, Options{TLSInspection: true, TLSPortName: "sg_bump"}); err == nil {
		t.Error("TLSBump on a URL rule was accepted")
	}
	policy.Clients[0].Entries = nil
	policy.Presets[1].NoBump = true
	if _, err := Render(policy, layout, Options{TLSInspection: true, TLSPortName: "sg_bump"}); err == nil {
		t.Error("preset with NoBump and ForceBump was accepted")
	}
}
