package anomaly

import (
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

var now = time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC)

func hoursAgo(h int) time.Time { return hourStart(now.Add(-time.Duration(h) * time.Hour)) }

func indicator(t *testing.T, result []Indicator, key string) Indicator {
	t.Helper()
	for _, item := range result {
		if item.Key == key {
			return item
		}
	}
	t.Fatalf("indicator %s missing", key)
	return Indicator{}
}

func TestBlockSpikeAndFanOut(t *testing.T) {
	in := Input{Now: now, Location: time.UTC, Clients: []store.Client{{ID: 1, Address: "203.0.113.1", Alias: "web-03"}}}
	// Baseline: 7 blocks per day on 7 days before the window.
	for day := 2; day <= 8; day++ {
		in.DeniedHosts = append(in.DeniedHosts, store.HostHour{Hour: hoursAgo(day * 24), ClientIP: "203.0.113.1", Host: "a.example", Denied: true, Requests: 7})
	}
	// Window: 30 different hosts in one hour, 2 blocks each = 60 blocks.
	for index := range 30 {
		in.DeniedHosts = append(in.DeniedHosts, store.HostHour{Hour: hoursAgo(2), ClientIP: "203.0.113.1",
			Host: "h" + string(rune('a'+index)) + ".example", Denied: true, Requests: 2})
	}
	// A quiet host below min_blocks.
	in.DeniedHosts = append(in.DeniedHosts, store.HostHour{Hour: hoursAgo(1), ClientIP: "203.0.113.2", Host: "x.example", Denied: true, Requests: 5})

	result := Compute(in, settings.DefaultAnomalies())
	spike := indicator(t, result, BlockSpike)
	if len(spike.Hosts) != 1 || spike.Hosts[0].Name != "web-03" || spike.Hosts[0].Value != 60 {
		t.Fatalf("block spike = %+v", spike.Hosts)
	}
	fan := indicator(t, result, FanOut)
	if len(fan.Hosts) != 1 || fan.Hosts[0].Value != 30 {
		t.Fatalf("fan out = %+v", fan.Hosts)
	}

	// Ignoring the destinations removes the host when ignored requests do
	// not count.
	cfg := settings.DefaultAnomalies()
	cfg.CountIgnored = false
	in.Ignored = []store.Ignored{{Kind: rule.Wildcard, Value: ".example"}}
	result = Compute(in, cfg)
	if indicator(t, result, BlockSpike).Alert() || indicator(t, result, FanOut).Alert() {
		t.Error("ignored destinations counted although count_ignored is false")
	}
	cfg.BlockSpike.Enabled = false
	if indicator(t, Compute(in, cfg), BlockSpike).Enabled {
		t.Error("disabled indicator reported as enabled")
	}
}

func TestIPTargetsPortsAndSilentHosts(t *testing.T) {
	in := Input{
		Now: now, Location: time.UTC,
		Clients: []store.Client{
			{ID: 1, Address: "203.0.113.1", LastSeenAt: now.Add(-time.Hour)},
			{ID: 2, Address: "203.0.113.2", LastSeenAt: now.AddDate(0, 0, -9)},
			{ID: 3, Address: "203.0.113.3", LastSeenAt: now.AddDate(0, 0, -20)}, // no group: not reported
		},
		Members: map[int64][]int64{1: {7}, 2: {7}},
		Ports:   []store.Port{{Port: 443, Protocol: rule.ProtocolHTTPS}},
		RecentHosts: []store.HostHour{
			{Hour: hoursAgo(3), ClientIP: "203.0.113.1", Host: "185.199.0.12", Denied: true, Requests: 4},
			{Hour: hoursAgo(3), ClientIP: "203.0.113.1", Host: "deb.debian.org", Requests: 40},
		},
		DeniedConnects: []store.ConnectCount{
			{ClientIP: "203.0.113.1", Authority: "185.199.0.12:8443", Host: "185.199.0.12", Requests: 4},
			{ClientIP: "203.0.113.2", Authority: "example.org:443", Host: "example.org", Requests: 9},
		},
	}
	result := Compute(in, settings.DefaultAnomalies())
	ip := indicator(t, result, IPTargets)
	if len(ip.Hosts) != 1 || ip.Hosts[0].Value != 4 || ip.Hosts[0].Detail[1] != "185.199.0.12" {
		t.Fatalf("ip targets = %+v", ip.Hosts)
	}
	ports := indicator(t, result, DeniedPorts)
	if len(ports.Hosts) != 1 || ports.Hosts[0].Address != "203.0.113.1" {
		t.Fatalf("denied ports = %+v", ports.Hosts)
	}
	silent := indicator(t, result, SilentHosts)
	if len(silent.Hosts) != 1 || silent.Hosts[0].Address != "203.0.113.2" || silent.Hosts[0].Detail[0] != "9" {
		t.Fatalf("silent hosts = %+v", silent.Hosts)
	}
}

func TestUnusualHour(t *testing.T) {
	in := Input{Now: now, Location: time.UTC}
	// Habit: active 08:00–09:00 on ten days.
	for day := 2; day <= 11; day++ {
		start := time.Date(now.Year(), now.Month(), now.Day()-day, 8, 0, 0, 0, time.UTC)
		in.ClientHours = append(in.ClientHours, store.ClientHour{Hour: start, ClientIP: "203.0.113.1", Requests: 50})
	}
	// New host with only one day of history: never judged.
	in.ClientHours = append(in.ClientHours,
		store.ClientHour{Hour: time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC), ClientIP: "203.0.113.2", Requests: 50},
		store.ClientHour{Hour: time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC), ClientIP: "203.0.113.2", Requests: 50},
		// Within the window: 08:00 is usual, 03:00 is not.
		store.ClientHour{Hour: time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC), ClientIP: "203.0.113.1", Requests: 50},
		store.ClientHour{Hour: time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC), ClientIP: "203.0.113.1", Requests: 12},
		store.ClientHour{Hour: time.Date(2026, 12, 7, 4, 0, 0, 0, time.UTC), ClientIP: "203.0.113.1", Requests: 2},
	)
	hosts := indicator(t, Compute(in, settings.DefaultAnomalies()), UnusualHour).Hosts
	if len(hosts) != 1 || hosts[0].Address != "203.0.113.1" || len(hosts[0].Detail) != 1 || hosts[0].Detail[0] != "03:00–04:00" {
		t.Fatalf("unusual hour = %+v", hosts)
	}
}
