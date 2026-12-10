package store

import (
	"reflect"
	"testing"
)

func TestDecryptedAddresses(t *testing.T) {
	policy := Policy{
		Clients: []PolicyTarget{
			{ID: 1, Addresses: []string{"10.0.0.1"}, TLSMode: TLSInherit},
			{ID: 2, Addresses: []string{"10.0.0.2"}, TLSMode: TLSSplice},
			{ID: 3, Addresses: []string{"10.0.0.3"}, TLSMode: TLSBump},
			{ID: 4, Addresses: []string{"10.0.0.4"}, TLSMode: TLSInherit},
			{ID: 5, Addresses: []string{"10.0.0.5"}, TLSMode: TLSBump},
		},
		Groups: []PolicyTarget{
			{ID: 10, TLSBump: true, Addresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}},
			{ID: 11, TLSBump: false, Addresses: []string{"10.0.0.4", "10.0.0.5"}},
		},
	}
	want := []string{"10.0.0.1", "10.0.0.3", "10.0.0.5"}
	if got := policy.DecryptedAddresses(); !reflect.DeepEqual(got, want) {
		t.Errorf("DecryptedAddresses() = %v, want %v", got, want)
	}
}
