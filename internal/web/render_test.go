package web

import "testing"

func TestHostWithBreaks(t *testing.T) {
	cases := map[string]string{
		"connectivitycheck.gstatic.com": "connectivitycheck<wbr>.gstatic<wbr>.com",
		"localhost":                     "localhost",
		"a<b>.example":                  "a&lt;b&gt;<wbr>.example",
	}
	for host, want := range cases {
		if got := string(hostWithBreaks(host)); got != want {
			t.Errorf("hostWithBreaks(%q) = %q, want %q", host, got, want)
		}
	}
}
