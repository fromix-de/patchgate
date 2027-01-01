package web

import (
	"testing"

	"github.com/fromix-de/patchgate/internal/store"
)

func TestBuildFlow(t *testing.T) {
	hosts := []store.StatsCount{{Key: "10.0.0.1", Requests: 600, Denied: 10}, {Key: "10.0.0.2", Requests: 300, Denied: 90}}
	targets := []store.StatsCount{{Key: "deb.debian.org", Requests: 500}, {Key: "blocked.example", Requests: 80, Denied: 80}, {Key: "a-very-long-destination-name.example.org", Requests: 200}}
	clients := map[string]store.Client{"10.0.0.1": {ID: 7, Address: "10.0.0.1", Alias: "pc-fin-12"}}
	p := buildFlow(1000, 100, hosts, targets, clients)

	if len(p.Hosts) != 3 || !p.Hosts[2].More || p.Hosts[2].Sub != 100 {
		t.Fatalf("hosts: %+v", p.Hosts)
	}
	if p.Hosts[0].Label != "pc-fin-12" || p.Hosts[0].Mono || p.Hosts[0].Href != "/clients/7" {
		t.Errorf("named host: %+v", p.Hosts[0])
	}
	if p.Hosts[1].Href != "/log?show=all&client=10.0.0.2" || !p.Hosts[1].Mono {
		t.Errorf("unknown host: %+v", p.Hosts[1])
	}
	// The blocked destination has no strand of its own; the rest of the
	// allowed requests is one row.
	if len(p.Targets) != 3 || p.Targets[0].Label != "deb.debian.org" || !p.Targets[2].More || p.Targets[2].Sub != 1000-100-500-200 {
		t.Fatalf("targets: %+v", p.Targets)
	}
	if r := []rune(p.Targets[1].Label); len(r) != 26 || r[25] != '…' {
		t.Errorf("long name not shortened: %q", p.Targets[1].Label)
	}
	if p.Hosts[0].Width <= p.Hosts[1].Width || p.Hosts[1].Width < flowMinWidth {
		t.Errorf("widths: %v %v", p.Hosts[0].Width, p.Hosts[1].Width)
	}
	if p.DeniedW == 0 || p.DeniedY <= p.Targets[2].Y {
		t.Errorf("blocked row: %+v", p)
	}
	for _, n := range append(p.Hosts, p.Targets...) {
		if n.GateY < float64(p.GateY) || n.GateY > float64(p.GateY+p.GateH) {
			t.Errorf("strand of %q misses the gate: %v", n.Label, n.GateY)
		}
	}
}
