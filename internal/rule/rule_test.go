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
	if suffixes := WildcardSuffixes("10.0.0.1"); len(suffixes) != 0 {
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

func TestNormalize(t *testing.T) {
	if _, err := Normalize("regex", "x"); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if got, err := Normalize(Wildcard, " .Example.org "); err != nil || got != ".example.org" {
		t.Fatalf("Normalize = %q, %v", got, err)
	}
}
