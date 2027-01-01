package store

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/fromix-de/libgate/netset"
	core "github.com/fromix-de/libgate/store"
)

func TestDecryptedSources(t *testing.T) {
	policy := Policy{
		Clients: []PolicyTarget{
			{ID: 1, Addresses: []string{"203.0.113.1"}, TLSMode: TLSInherit},
			{ID: 2, Addresses: []string{"203.0.113.2"}, TLSMode: TLSSplice},
			{ID: 3, Addresses: []string{"203.0.113.3"}, TLSMode: TLSBump},
			{ID: 4, Addresses: []string{"203.0.113.4"}, TLSMode: TLSInherit},
			{ID: 5, Addresses: []string{"203.0.113.5"}, TLSMode: TLSBump},
			{ID: 6, Addresses: []string{"198.51.100.1"}, TLSMode: TLSSplice},
		},
		Groups: []PolicyTarget{
			{ID: 10, TLSBump: true, Addresses: []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}},
			{ID: 12, TLSBump: true, Networks: []core.Network{{Prefix: netip.MustParsePrefix("198.51.100.0/30"), Excluded: []netip.Addr{netip.MustParseAddr("198.51.100.0")}}}},
			{ID: 11, TLSBump: false, Addresses: []string{"203.0.113.4", "203.0.113.5"}},
		},
	}
	want := []string{"198.51.100.2/31", "203.0.113.1", "203.0.113.3", "203.0.113.5"}
	sources, err := policy.DecryptedSources()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, source := range sources {
		got = append(got, netset.String(source))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecryptedSources() = %v, want %v", got, want)
	}
}
