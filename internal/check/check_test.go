package check

import (
	"errors"
	"testing"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func testPolicy() store.Policy {
	return store.Policy{
		Clients: []store.PolicyTarget{
			{ID: 1, Addresses: []string{"203.0.113.5"}, TLSMode: store.TLSInherit, Entries: []store.Entry{
				{Kind: rule.Domain, Value: "registry.npmjs.org"},
				{Kind: rule.Prefix, Value: "https://github.com/acme/"},
				{Kind: rule.URL, Value: "http://plain.example/file.txt"},
				{Kind: rule.Domain, Value: "ftps.example.org", Override: rule.Override{Port: 990, Protocol: rule.ProtocolTunnel}},
				{Kind: rule.Domain, Value: "api.example.org", Override: rule.Override{Port: 8443, Protocol: rule.ProtocolHTTPS}},
			}},
			{ID: 2, Addresses: []string{"203.0.113.6"}, TLSMode: store.TLSSplice},
		},
		Groups: []store.PolicyTarget{
			{ID: 3, Addresses: []string{"203.0.113.5", "203.0.113.6"}, TLSBump: true, PresetIDs: []int64{7, 8},
				Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".docker.io"}}},
		},
		Presets: []store.PolicyPreset{
			{ID: 7, Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".debian.org"}}},
			{ID: 8, NoBump: true, Entries: []store.Entry{{Kind: rule.Domain, Value: "bank.example"}}},
		},
		Ports: []store.Port{
			{Port: 80, Protocol: rule.ProtocolHTTP}, {Port: 443, Protocol: rule.ProtocolHTTPS},
			{Port: 21, Protocol: rule.ProtocolFTP}, {Port: 22, Protocol: rule.ProtocolTunnel},
		},
		TLSExceptions: []store.Entry{{Kind: rule.Wildcard, Value: ".pinned.example"}},
	}
}

var host5 = Subject{Address: "203.0.113.5", ClientID: 1, GroupIDs: []int64{3}}

func run(t *testing.T, subject Subject, input string, tls bool) Result {
	t.Helper()
	request, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse(%q): %v", input, err)
	}
	return Evaluate(testPolicy(), subject, request, tls)
}

func TestParse(t *testing.T) {
	cases := map[string]Request{
		"example.com":                     {Kind: KindConnect, Host: "example.com", Port: 443},
		"Example.com:990":                 {Kind: KindConnect, Host: "example.com", Port: 990},
		"https://GitHub.com":              {Kind: KindHTTPS, Host: "github.com", Port: 443, URL: "https://github.com/"},
		"https://a.example:8443/x?y=1#f":  {Kind: KindHTTPS, Host: "a.example", Port: 8443, URL: "https://a.example:8443/x?y=1"},
		"http://a.example/b":              {Kind: KindHTTP, Host: "a.example", Port: 80, URL: "http://a.example/b"},
		"[2001:DB8::1]":                   {Kind: KindConnect, Host: "[2001:db8::1]", Port: 443},
		"[2001:db8::1]:22":                {Kind: KindConnect, Host: "[2001:db8::1]", Port: 22},
		"http://[2001:db8::1]:8080/b":     {Kind: KindHTTP, Host: "[2001:db8::1]", Port: 8080, URL: "http://[2001:db8::1]:8080/b"},
		"ftp://mirror.example:2121/pub/x": {Kind: KindFTP, Host: "mirror.example", Port: 2121},
	}
	for input, want := range cases {
		if got, err := Parse(input); err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", input, got, err, want)
		}
	}
	for _, input := range []string{"", "gopher://a.example/", "a.example:0", "a.example:99999", "bad host", "https://a b/", "[2001:db8::1", "[2001:db8::1]x:22"} {
		if _, err := Parse(input); !errors.Is(err, ErrInvalidDestination) {
			t.Errorf("Parse(%q) err = %v", input, err)
		}
	}
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name    string
		subject Subject
		input   string
		tls     bool
		allowed bool
		reason  string
		tlsMode string
		tlsWhy  string
		source  Source
	}{
		{"own domain, group decrypts", host5, "registry.npmjs.org", true, true, "", TLSBump, ReasonInspectionOn, Source{ClientID: 1}},
		{"preset via group", host5, "https://deb.debian.org/debian/", true, true, "", TLSBump, ReasonInspectionOn, Source{GroupID: 3, PresetID: 7}},
		{"group wildcard covers apex", host5, "docker.io", true, true, "", TLSBump, ReasonInspectionOn, Source{GroupID: 3}},
		{"unknown destination", host5, "pypi.org", true, false, ReasonNoMatch, "", "", Source{}},
		{"port not in table", host5, "registry.npmjs.org:8080", true, false, ReasonPortNotAllowed, "", "", Source{}},
		{"prefix forces decryption", host5, "https://github.com/acme/tools/x.tgz", true, true, "", TLSBump, ReasonURLRule, Source{ClientID: 1}},
		{"prefix path outside", host5, "https://github.com/other/", true, false, ReasonPathNotAllowed, TLSBump, ReasonURLRule, Source{}},
		{"prefix needs tls inspection", host5, "https://github.com/acme/x", false, false, ReasonNoMatch, "", "", Source{}},
		{"tunnel override", host5, "ftps.example.org:990", true, true, "", TLSSplice, ReasonTunnelRule, Source{ClientID: 1}},
		{"https override", host5, "https://api.example.org:8443/v1", true, true, "", TLSBump, ReasonInspectionOn, Source{ClientID: 1}},
		{"no-bump preset", host5, "bank.example", true, true, "", TLSSplice, ReasonPresetNoBump, Source{GroupID: 3, PresetID: 8}},
		{"plain http url rule", host5, "http://plain.example/file.txt", true, true, "", "", "", Source{ClientID: 1}},
		{"plain http domain", host5, "http://registry.npmjs.org/x", true, true, "", "", "", Source{ClientID: 1}},
		{"tls disabled", host5, "registry.npmjs.org", false, true, "", TLSSplice, ReasonTLSDisabled, Source{ClientID: 1}},
		{"host splice beats group", Subject{Address: "203.0.113.6", ClientID: 2, GroupIDs: []int64{3}}, "docker.io", true, true, "", TLSSplice, ReasonInspectionOff, Source{GroupID: 3}},
		{"group subject", Subject{GroupIDs: []int64{3}}, "registry.npmjs.org", true, false, ReasonNoMatch, "", "", Source{}},
		{"group subject decrypts", Subject{GroupIDs: []int64{3}}, "hub.docker.io", true, true, "", TLSBump, ReasonInspectionOn, Source{GroupID: 3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, tc.subject, tc.input, tc.tls)
			if got.Allowed != tc.allowed || got.Reason != tc.reason || got.TLS != tc.tlsMode || got.TLSReason != tc.tlsWhy {
				t.Fatalf("got allowed=%t reason=%q tls=%q/%q, want %t %q %q/%q",
					got.Allowed, got.Reason, got.TLS, got.TLSReason, tc.allowed, tc.reason, tc.tlsMode, tc.tlsWhy)
			}
			if tc.allowed && (len(got.Matches) == 0 || got.Matches[0].Source != tc.source) {
				t.Errorf("matches = %+v, want first from %+v", got.Matches, tc.source)
			}
		})
	}
}

func TestExceptionWins(t *testing.T) {
	policy := testPolicy()
	policy.Clients[0].Entries = append(policy.Clients[0].Entries, store.Entry{Kind: rule.Domain, Value: "app.pinned.example"})
	request, _ := Parse("app.pinned.example")
	got := Evaluate(policy, host5, request, true)
	if !got.Allowed || got.TLS != TLSSplice || got.TLSReason != ReasonException {
		t.Errorf("got %+v", got)
	}
}

func TestDestinationBump(t *testing.T) {
	policy := testPolicy()
	policy.Groups[0].TLSBump = false
	policy.Groups[0].Entries = append(policy.Groups[0].Entries,
		store.Entry{Kind: rule.Domain, Value: "secure.example", TLSBump: true},
		store.Entry{Kind: rule.Domain, Value: "app.pinned.example", TLSBump: true},
		store.Entry{Kind: rule.Domain, Value: "api.secure.example", TLSBump: true, Override: rule.Override{Port: 8443, Protocol: rule.ProtocolHTTPS}})
	policy.Presets = append(policy.Presets, store.PolicyPreset{ID: 9, ForceBump: true,
		Entries: []store.Entry{{Kind: rule.Wildcard, Value: ".inspect.example"}}})
	policy.Groups[0].PresetIDs = append(policy.Groups[0].PresetIDs, 9)
	host6 := Subject{Address: "203.0.113.6", ClientID: 2, GroupIDs: []int64{3}}
	cases := []struct {
		name    string
		subject Subject
		input   string
		tlsMode string
		tlsWhy  string
	}{
		{"rule always", host5, "secure.example", TLSBump, ReasonDestination},
		{"rule with https port", host5, "api.secure.example:8443", TLSBump, ReasonDestination},
		{"preset always", host5, "www.inspect.example", TLSBump, ReasonDestination},
		{"other destination", host5, "docker.io", TLSSplice, ReasonInspectionOff},
		{"never host wins", host6, "secure.example", TLSSplice, ReasonHostNever},
		{"exception wins", host5, "app.pinned.example", TLSSplice, ReasonException},
		{"group subject", Subject{GroupIDs: []int64{3}}, "secure.example", TLSBump, ReasonDestination},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request, err := Parse(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			got := Evaluate(policy, tc.subject, request, true)
			if !got.Allowed || got.TLS != tc.tlsMode || got.TLSReason != tc.tlsWhy {
				t.Fatalf("got allowed=%t reason=%q tls=%q/%q, want %q/%q",
					got.Allowed, got.Reason, got.TLS, got.TLSReason, tc.tlsMode, tc.tlsWhy)
			}
		})
	}
}
