package config

import (
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestParseParentProxy(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want ParentProxy
		err  error
	}{
		{"", ParentProxy{}, nil},
		{"proxy.example.org", ParentProxy{Address: "proxy.example.org", Port: DefaultParentPort}, nil},
		{"192.0.2.1:8080", ParentProxy{Address: "192.0.2.1", Port: 8080}, nil},
		{"svc:pa:ss@proxy.example.org:3129", ParentProxy{Address: "proxy.example.org", Port: 3129, Username: "svc", Password: "pa:ss"}, nil},
		{"svc@proxy.example.org", ParentProxy{}, ErrParentLogin},
		{"svc:@proxy.example.org", ParentProxy{}, ErrParentLogin},
		{`svc:p"w@proxy.example.org`, ParentProxy{}, ErrParentLogin},
		{"proxy.example.org:0", ParentProxy{}, ErrParentPort},
		{"proxy.example.org:x", ParentProxy{}, ErrParentPort},
		{"proxy_example", ParentProxy{}, ErrParentAddress},
		{"[2001:db8::1]:8080", ParentProxy{Address: "2001:db8::1", Port: 8080}, nil},
		{"u:p@[2001:db8::1]", ParentProxy{Address: "2001:db8::1", Port: DefaultParentPort, Username: "u", Password: "p"}, nil},
		{"2001:db8::1", ParentProxy{}, ErrParentAddress},
		{"[fe80::1]", ParentProxy{}, ErrParentAddress},
	} {
		got, err := ParseParentProxy(tc.in)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%q: err = %v, want %v", tc.in, err, tc.err)
			}
			continue
		}
		if err != nil || got.Address != tc.want.Address || got.Port != tc.want.Port ||
			got.Username != tc.want.Username || got.Password != tc.want.Password {
			t.Errorf("%q = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
}

func TestParentProxyValidate(t *testing.T) {
	ok := ParentProxy{Address: "proxy.example.org", Port: 3128, Direct: []string{"example.org", ".example.net", "10.0.0.0/8", "192.0.2.1", "2001:db8::/32", "fd00::1"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]ParentProxy{
		"login without address":  {Username: "a", Password: "b"},
		"direct without address": {Direct: []string{"example.org"}},
		"upper case address":     {Address: "Proxy.example.org", Port: 3128},
		"top level domain":       {Address: "proxy.example.org", Port: 3128, Direct: []string{"org"}},
		"mapped network":         {Address: "proxy.example.org", Port: 3128, Direct: []string{"::ffff:192.0.2.0/120"}},
		"user without password":  {Address: "proxy.example.org", Port: 3128, Username: "a"},
		"colon in user":          {Address: "proxy.example.org", Port: 3128, Username: "a:b", Password: "c"},
		"percent in password":    {Address: "proxy.example.org", Port: 3128, Username: "a", Password: "100%"},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParentProxyYAML(t *testing.T) {
	p := ParentProxy{Address: "proxy.example.org", Port: 3128, Username: "svc", Password: "a:b&c|d"}
	lines, err := ParentProxyYAML(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(lines), "  parent:\n    address: proxy.example.org\n") {
		t.Fatalf("lines:\n%s", lines)
	}
	var back struct {
		Squid struct {
			Parent ParentProxy `yaml:"parent"`
		} `yaml:"squid"`
	}
	if err := yaml.Unmarshal(append([]byte("squid:\n"), lines...), &back); err != nil {
		t.Fatal(err)
	}
	if back.Squid.Parent.Password != p.Password || back.Squid.Parent.Port != 3128 {
		t.Errorf("read back %+v", back.Squid.Parent)
	}
}
