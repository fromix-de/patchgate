package validate

import "testing"

func TestHostname(t *testing.T) {
	valid := map[string]string{
		"deb.debian.org":     "deb.debian.org",
		"Example.COM":        "example.com",
		"xn--bcher-kva.de":   "xn--bcher-kva.de",
		"intranet":           "intranet",
		"10.0.0.1":           "10.0.0.1",
		"a-b.c-d.example.io": "a-b.c-d.example.io",
	}
	for input, want := range valid {
		got, err := Hostname(input)
		if err != nil || got != want {
			t.Errorf("Hostname(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	invalid := []string{
		"", ".example.com", "example.com.", "-a.com", "a-.com", "a..com", "exa mple.com",
		"example.com\nhttp_access allow all", "example.com\"", "*.example.com", "::1", "1.2.3", "a_b.com",
		"example.123",
	}
	for _, input := range invalid {
		if _, err := Hostname(input); err == nil {
			t.Errorf("Hostname(%q) accepted", input)
		}
	}
}

func TestWildcardDomain(t *testing.T) {
	if got, err := WildcardDomain(".Debian.org"); err != nil || got != ".debian.org" {
		t.Fatalf("WildcardDomain = %q, %v", got, err)
	}
	for _, input := range []string{"debian.org", ".com", ".", "..debian.org", ".10.0.0.1", ".a b.org"} {
		if _, err := WildcardDomain(input); err == nil {
			t.Errorf("WildcardDomain(%q) accepted", input)
		}
	}
}

func TestHTTPURL(t *testing.T) {
	valid := map[string]string{
		"http://Example.com/":               "http://example.com/",
		"http://example.com:8080/a/b.deb":   "http://example.com:8080/a/b.deb",
		"HTTP://example.com/p%20q~x":        "http://example.com/p%20q~x",
		"http://10.0.0.1/pool/main/a_b.deb": "http://10.0.0.1/pool/main/a_b.deb",
	}
	for input, want := range valid {
		got, err := HTTPURL(input)
		if err != nil || got != want {
			t.Errorf("HTTPURL(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	invalid := []string{
		"https://example.com/", "http://example.com", "http://example.com/a?b=c", "http://example.com/a#x",
		"http://example.com/a b", "http://example.com/%zz", "http://example.com:0/", "http://example.com:080/",
		"http://example.com/\n", "http://user@example.com/", "http:///path",
	}
	for _, input := range invalid {
		if _, err := HTTPURL(input); err == nil {
			t.Errorf("HTTPURL(%q) accepted", input)
		}
	}
}

func TestIPAddress(t *testing.T) {
	cases := map[string]string{"10.0.0.1": "10.0.0.1", "::ffff:10.0.0.1": "10.0.0.1", "2001:DB8::1": "2001:db8::1"}
	for input, want := range cases {
		got, err := IPAddress(input)
		if err != nil || got.String() != want {
			t.Errorf("IPAddress(%q) = %v, %v; want %s", input, got, err, want)
		}
	}
	for _, input := range []string{"", "10.0.0.0/24", "fe80::1%em0", "host"} {
		if _, err := IPAddress(input); err == nil {
			t.Errorf("IPAddress(%q) accepted", input)
		}
	}
}

func TestNamesAndText(t *testing.T) {
	for _, input := range []string{"Büro-Clients 2", "Debian Updates & Security", "OpenBSD Base, Syspatch & Packages"} {
		if _, err := Name(input); err != nil {
			t.Errorf("Name(%q) rejected: %v", input, err)
		}
	}
	for _, input := range []string{"", " ", "-x", "a\nb", "a<b", `a"b`, "a'b"} {
		if _, err := Name(input); err == nil {
			t.Errorf("Name(%q) accepted", input)
		}
	}
	if _, err := Username("Admin"); err == nil {
		t.Error("Username accepted upper case")
	}
	if _, err := Text("line\nbreak", 100); err == nil {
		t.Error("Text accepted a control character")
	}
	if err := AbsolutePath("/etc/squid/../passwd"); err == nil {
		t.Error("AbsolutePath accepted traversal")
	}
	if err := AbsolutePath("/etc/squid/conf.d"); err != nil {
		t.Errorf("AbsolutePath rejected valid path: %v", err)
	}
}

func TestWebURL(t *testing.T) {
	valid := map[string]string{
		"https://GitHub.com/acme/":     "https://github.com/acme/",
		"HTTPS://example.com:443/a":    "https://example.com/a",
		"https://example.com:8443/a.b": "https://example.com:8443/a.b",
		"http://example.com/":          "http://example.com/",
	}
	for input, want := range valid {
		got, err := WebURL(input)
		if err != nil || got != want {
			t.Errorf("WebURL(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"https://example.com", "https://example.com/a?b", "ftp://example.com/", "https://user@example.com/", "https://example.com:99999/"} {
		if _, err := WebURL(input); err == nil {
			t.Errorf("WebURL(%q) accepted", input)
		}
	}
}
