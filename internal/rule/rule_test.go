package rule

import (
	"reflect"
	"testing"
)

func TestWildcardSuffixes(t *testing.T) {
	got := WildcardSuffixes("a.b.example.com")
	want := []string{".a.b.example.com", ".b.example.com", ".example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("WildcardSuffixes = %v, want %v", got, want)
	}
	if suffixes := WildcardSuffixes("203.0.113.1"); len(suffixes) != 0 {
		t.Fatalf("IPv4 literal produced wildcards: %v", suffixes)
	}
}

func TestDefaultWildcard(t *testing.T) {
	cases := map[string]string{"deb.debian.org": ".debian.org", "example.com": ".example.com"}
	for host, want := range cases {
		if got, ok := DefaultWildcard(host); !ok || got != want {
			t.Errorf("DefaultWildcard(%q) = %q, %v; want %q", host, got, ok, want)
		}
	}
	if _, ok := DefaultWildcard("intranet"); ok {
		t.Error("single label host produced a wildcard")
	}
}

func TestURLRegex(t *testing.T) {
	got := URLRegex(URL, "http://example.com/a+b/(x).deb")
	want := `^http://example\.com/a\+b/\(x\)\.deb$`
	if got != want {
		t.Fatalf("URLRegex = %q, want %q", got, want)
	}
	if got := URLRegex(Prefix, "https://example.com/org/"); got != `^https://example\.com/org/` {
		t.Fatalf("prefix URLRegex = %q", got)
	}
}

func TestURLRegexOfEncodedPath(t *testing.T) {
	if got := URLRegex(URL, "http://example.com/a%20b/%C3%BC%5b1%5D"); got != `^http://example\.com/a[ ]b/`+"\u00fc"+`\[1\]$` {
		t.Fatalf("URLRegex = %q", got)
	}
}

func TestMatchesURL(t *testing.T) {
	prefix := "http://example.com/updates/"
	for url, want := range map[string]bool{
		prefix:                           true,
		prefix + "a/b.deb":               true,
		prefix + "a%20b?x=1":             true,
		prefix + "..a/b..c/.":            true,
		prefix + ".git/./x":              true,
		"http://example.com/%75pdates/x": true,
		"http://example.com/other":       false,
		prefix + "../admin":              false,
		prefix + "..":                    false,
		prefix + "%2e%2E/admin":          false,
		prefix + "x/.%2e%2fadmin":        false,
		prefix + "..%5cadmin":            false,
		prefix + "..;/admin":             false,
		prefix + "%3f/../admin":          false,
		prefix + "%252e%252e/admin":      false,
	} {
		if got := MatchesURL(Prefix, prefix, url); got != want {
			t.Errorf("prefix allows %s: %v", url, got)
		}
	}
	if !MatchesURL(URL, "http://example.com/a%20b", "http://example.com/a%20b") || MatchesURL(URL, prefix, prefix+"x") || MatchesURL(Domain, prefix, prefix) {
		t.Error("exact URL")
	}
}

func TestNormalize(t *testing.T) {
	for _, value := range []string{"http://example.com/a/../b", "http://example.com/a/%2e%2e/b", "http://example.com/a%0ab"} {
		for _, kind := range []Kind{URL, Prefix} {
			if _, err := Normalize(kind, value); err == nil {
				t.Errorf("%s %q accepted", kind, value)
			}
		}
	}
	if _, err := Normalize("regex", "x"); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if got, err := Normalize(Wildcard, " .Example.org "); err != nil || got != ".example.org" {
		t.Fatalf("Normalize = %q, %v", got, err)
	}
	for _, value := range []string{"2001:db8::1", " [2001:DB8::1] "} {
		if got, err := Normalize(Domain, value); err != nil || got != "[2001:db8::1]" {
			t.Errorf("Normalize(%q) = %q, %v", value, got, err)
		}
	}
	if got := WildcardSuffixes("[2001:db8::1]"); got != nil {
		t.Errorf("wildcards of an address: %v", got)
	}
	if host, port := URLHostPort("https://[2001:db8::1]:8443/a"); host != "[2001:db8::1]" || port != 8443 {
		t.Errorf("URLHostPort = %q, %d", host, port)
	}
}
