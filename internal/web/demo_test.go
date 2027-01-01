//go:build demo

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	libconfig "github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/gatectl"
	_ "github.com/fromix-de/libgate/module/system"
	"github.com/fromix-de/libgate/pairstate"
	"github.com/fromix-de/libgate/redact"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// The demo is a web interface with invented data for the screenshots of the
// manual (docs/screenshots/capture.mjs). It is built only with the tag
// "demo" and listens on 127.0.0.1. All addresses are from the ranges for
// documentation (RFC 5737).
//
//	DEMO_LANG=de go test -tags demo -run TestDemo -timeout 0 ./internal/web

const demoAddr = "127.0.0.1:19011"

// TestMain answers for gatectl when the module calls this binary as doas.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "-n" && os.Args[3] == "web" {
		var request gatectl.Request
		if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(demoGatectl(request)); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func demoGatectl(r gatectl.Request) gatectl.Response {
	now := time.Now()
	switch r.Op {
	case gatectl.OpState:
		return gatectl.Response{State: &gatectl.State{Revision: "1",
			DNS: gatectl.DNS{Servers: []string{"203.0.113.53"}}, SystemDNS: gatectl.DNS{Servers: []string{"192.0.2.53"}},
			Access: gatectl.Access{Interface: "em0", Revision: "1", Sources: []string{"192.0.2.0/24"},
				Clients: []string{"198.51.100.0/24"}, ClientsAddress: "198.51.100.10", ClientsPort: "3128"},
			Interfaces: []gatectl.Interface{
				{Name: "em0", Mode: "static", Address: "192.0.2.11/24", Live: []string{"192.0.2.11/24"}, Roles: []string{"MGMT"}, Editable: true, MAC: "00:00:5e:00:53:01", Link: "active"},
				{Name: "em1", Rdomain: 1, Mode: "static", Address: "198.51.100.11/24", Live: []string{"198.51.100.11/24"}, Roles: []string{"INT"}, Editable: true, MAC: "00:00:5e:00:53:02", Link: "active", Shared: "198.51.100.10", SharedActive: true},
				{Name: "em2", Rdomain: 1, Mode: "static", Address: "203.0.113.11/24", Live: []string{"203.0.113.11/24"}, Roles: []string{"EXT"}, Editable: true, MAC: "00:00:5e:00:53:03", Link: "active", Shared: "203.0.113.10", SharedActive: true},
				{Name: "aggr0", Mode: "none", Ports: []string{"em3", "em4"}, PortsDown: []string{"em4"}, Editable: true, MAC: "00:00:5e:00:53:04", Link: "active"},
				{Name: "em3", Mode: "none", Bundle: "aggr0", MAC: "00:00:5e:00:53:04", Link: "active", Note: gatectl.Plain(demoText("gehört zu aggr0", "belongs to aggr0"))},
				{Name: "em4", Mode: "none", Bundle: "aggr0", MAC: "00:00:5e:00:53:05", Note: gatectl.Plain(demoText("gehört zu aggr0", "belongs to aggr0"))},
				{Name: "vlan30", Rdomain: 1, Mode: "static", Address: "198.18.30.11/24", Live: []string{"198.18.30.11/24"}, Parent: "aggr0", Editable: true, MAC: "00:00:5e:00:53:04", Link: "active"}},
			Gateways: []gatectl.Gateway{{Address: "192.0.2.1", File: "/etc/mygate"}, {Rdomain: 1, Address: "203.0.113.1", File: "/etc/hostname.em2"}},
			Routes:   []gatectl.Route{{Destination: "10.20.0.0/16", Gateway: "192.0.2.2", Interface: "em0"}},
			Outbound: gatectl.Outgoing{Services: []gatectl.OutboundService{
				{Name: "dns", Target: gatectl.Target{Hosts: []string{"192.0.2.53", "203.0.113.53"}, Ports: "53"}},
				{Name: "ntp", Target: gatectl.Target{Hosts: []string{"192.0.2.123"}, Ports: "123"}},
				{Name: "syslog", Target: gatectl.Target{Hosts: []string{"192.0.2.60"}, Ports: "6514"}},
				{Name: "proxy", Target: gatectl.Target{Any: true, Ports: "80, 443"}}}}}}
	case gatectl.OpSystem:
		return gatectl.Response{System: &gatectl.SystemInfo{Hostname: "proxy01", Domain: "example.org", Version: "OpenBSD 8.0", Time: now,
			Booted: now.Add(-19*24*time.Hour - 5*time.Hour), Load: "0.18 0.21 0.19",
			RAM:   &gatectl.Memory{Size: "2.0G", Active: "412M", Free: "1.1G", Cache: "390M", Capacity: "20%"},
			Disks: []gatectl.Disk{{Mount: "/", Size: "986M", Used: "182M", Capacity: "19%"}, {Mount: "/usr", Size: "3.9G", Used: "1.6G", Capacity: "43%"}, {Mount: "/var", Size: "24.2G", Used: "3.1G", Capacity: "13%"}},
			Links: []gatectl.Link{{Name: "em0", MTU: 1500, Addresses: []string{"192.0.2.11/24"}}, {Name: "em1", MTU: 1500, Addresses: []string{"198.51.100.11/24"}}, {Name: "em2", MTU: 1500, Addresses: []string{"203.0.113.11/24"}}},
			Services: []gatectl.Service{{Name: "cron", Running: true}, {Name: "ntpd", Running: true, Restart: true}, {Name: "patchgate", Running: true, Restart: true},
				{Name: "smtpd", Running: true, Restart: true}, {Name: "snmpd", Running: true, Restart: true}, {Name: "squid", Running: true, Restart: true},
				{Name: "sshd", Running: true}, {Name: "syslogd", Running: true}, {Name: "unbound", Running: true, Restart: true}},
			Filter: &gatectl.Filter{Enabled: true, Rules: 41}, Switches: []string{"library_aslr"}, Zone: "Europe/Berlin",
			NTPServers: []string{"192.0.2.123"}, NTPTrust: gatectl.TrustNo, NTPStatus: "1/1 peers valid, clock synced, stratum 3",
			LogHost: "192.0.2.60", LogPort: 6514, LogProto: "tls", LogLink: &gatectl.LogLink{State: gatectl.LogConnected},
			SNMP: &gatectl.SNMP{Enabled: true, Sources: []string{"192.0.2.70"}, Port: gatectl.SNMPPort, User: "monitoring", Hash: "sha256", Contact: "it-betrieb@example.org", Location: "RZ 1"}}}
	case gatectl.OpUpdateState:
		return gatectl.Response{Update: &gatectl.UpdateState{Mirror: gatectl.DefaultMirror, Proxy: &gatectl.UpdateProxy{},
			Latest: &gatectl.UpdateLatest{Product: "patchgate", Version: "1.0.0", Installed: "1.0.0", Patches: 1, Packages: 1, Release: "8.0", Checked: now.Add(-3 * time.Hour),
				Items: []gatectl.UpdateItem{
					{Kind: gatectl.UpdateSystem, Name: "003_example", Summary: "Example of a patch", Date: "2026-12-21", Class: gatectl.ClassSecurity},
					{Kind: gatectl.UpdatePackages, Name: "squid", Summary: "WWW and FTP proxy cache and accelerator", Date: "2026-12-22", From: "7.8p0v0", To: "7.8p1v0", Service: "squid"}},
				Areas: []gatectl.UpdateArea{{Kind: gatectl.UpdateProduct, Installed: gatectl.Plain("1.0.0")}, {Kind: gatectl.UpdateSystem, Installed: gatectl.Plain("002")}, {Kind: gatectl.UpdatePackages}}}}}
	case gatectl.OpInventory:
		return gatectl.Response{Inventory: &gatectl.Inventory{Platform: "1.0.0", Kernel: "OpenBSD 8.0 (GENERIC.MP)", Machine: "amd64", Processor: "Example CPU", Processors: "2", Memory: "2.0G",
			Boot: now.Add(-461 * time.Hour), SecureLevel: "1", Packages: []string{"squid-7.8p0v0"},
			Mounts:    []gatectl.Mount{{Device: "/dev/sd0a", Path: "/", Type: "ffs"}, {Device: "/dev/sd0e", Path: "/var", Type: "ffs", Options: "nodev, nosuid"}},
			Users:     []gatectl.LocalUser{{Name: "admin", ID: "1000", Shell: "/bin/ksh", Groups: []string{"wheel"}, Password: true}},
			Listeners: []gatectl.Socket{{Protocol: "tcp", Address: "192.0.2.11:22", User: "root", Program: "sshd"}, {Protocol: "tcp", Address: "192.0.2.11:8443", User: "_patchgate", Program: "patchgate"}, {Protocol: "tcp", Address: "198.51.100.10:3128", User: "_squid", Program: "squid", Rdomain: 1}},
			Rules:     "block drop log all\n", Files: []redact.File{redact.NewFile("/etc/doas.conf", "root:wheel", "0600", []byte("permit :wheel\n"))}}}
	default:
		return gatectl.Response{Message: gatectl.Plain("ok")}
	}
}

// demoText returns the text in the language of the demo.
func demoText(de, en string) string {
	if os.Getenv("DEMO_LANG") == "en" {
		return en
	}
	return de
}

func TestDemo(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The module wants an absolute path without a drive letter.
	volume := filepath.VolumeName(self)
	if volume != "" {
		t.Chdir(volume + `\`)
	}
	module := libconfig.ModuleConfig{Enabled: true}
	if err := module.Settings.Encode(map[string]string{"doas": filepath.ToSlash(self[len(volume):])}); err != nil {
		t.Fatal(err)
	}
	testVersion = "1.0.0"
	fresh := os.Getenv("DEMO_FRESH") != ""
	env := newTestEnvWith(t, func(c *config.Config) {
		c.UI.DefaultLanguage = demoText("de", "en")
		c.UI.Timezone = "Europe/Berlin"
		c.TLS.Enabled = !fresh
		c.TLS.Mode = config.TLSModeCSR
		c.Squid.Listen = "198.51.100.10:3128"
		c.Modules = map[string]libconfig.ModuleConfig{"system": module}
	})
	ctx, now := context.Background(), time.Now()
	if !fresh {
		env.certAnswer = usableCertAnswer(t, config.TLSModeCSR)
		if _, err := env.certs.Status(ctx); err != nil {
			t.Fatal(err)
		}
		env.pair = &pairstate.Status{Node: "proxy01", Partner: "proxy02", Management: "192.0.2.12", Paired: true, Active: true, Preferred: "proxy01",
			Shared: []string{"198.51.100.10", "203.0.113.10"}, Since: now.Add(-461 * time.Hour), Contact: now, Synced: now, Updated: now.Add(24 * time.Hour), Result: string(pairstate.Same)}
	}
	if err := presets.SeedOnce(ctx, env.store, "", now); err != nil {
		t.Fatal(err)
	}
	if err := env.store.InTx(ctx, func(q store.Queries) error {
		if _, err := q.Conn().ExecContext(ctx, "DELETE FROM log_entries"); err != nil {
			return err
		}
		for port, protocol := range map[int]string{80: rule.ProtocolHTTP, 443: rule.ProtocolHTTPS} {
			if err := q.PutPort(ctx, store.Port{Port: port, Protocol: protocol}); err != nil {
				return err
			}
		}
		if fresh {
			return nil
		}
		return (&demoSeed{q: q, now: now, rnd: rand.New(rand.NewSource(7))}).run(ctx)
	}); err != nil {
		t.Fatal(err)
	}
	if !fresh {
		values := env.live.Values()
		values.Notify.Enabled, values.Notify.Recipients = true, []string{"it-betrieb@example.org", "soc@example.org"}
		values.Documentation.Operator, values.Documentation.Location = demoText("Beispielbehörde", "Example authority"), demoText("Rechenzentrum 1", "Data centre 1")
		if err := env.live.Save(values, []string{"de", "en"}); err != nil {
			t.Fatal(err)
		}
		if err := env.backups.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if err := env.store.Q().SetMeta(ctx, "update.online", "1"); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("demo on http://" + demoAddr)
	t.Fatal(http.ListenAndServe(demoAddr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.browsers.Authorize(r, env.admin.Username)
		env.handler.ServeHTTP(w, r)
	})))
}

type demoSeed struct {
	q   store.Queries
	now time.Time
	rnd *rand.Rand
	log []store.LogEntry
}

type demoHost struct {
	address, name string
	group         int
	targets       []string
}

// request adds one request to the log.
func (d *demoSeed) request(at time.Time, address, host string, port int, denied bool) {
	debian := host == "deb.debian.org" || host == "security.debian.org"
	entry := store.LogEntry{Time: at, ClientIP: address, Host: host, Method: "CONNECT", URL: fmt.Sprintf("%s:%d", host, port),
		ResultCode: "TCP_TUNNEL", HTTPStatus: 200, BumpMode: "splice", ElapsedMS: 40 + int64(d.rnd.Intn(4000)), MIME: "-"}
	switch {
	case denied:
		entry.ResultCode, entry.HTTPStatus, entry.Denied, entry.BumpMode, entry.ElapsedMS = "TCP_DENIED", 403, true, "-", 0
		entry.ErrCode = "ERR_ACCESS_DENIED"
	case debian && d.rnd.Intn(3) > 0:
		entry.ResultCode, entry.Method, entry.URL, entry.BumpMode = "TCP_MISS", "GET", "https://"+host+[]string{"/debian/dists/stable/InRelease", "/debian/pool/main/o/openssl/openssl_3.5.4-1_amd64.deb"}[d.rnd.Intn(2)], "bump"
	}
	d.log = append(d.log, entry)
}

func (d *demoSeed) run(ctx context.Context) error {
	q, now := d.q, d.now
	debian := []string{"deb.debian.org", "security.debian.org"}
	windows := []string{"download.windowsupdate.com", "slscr.update.microsoft.com", "fe3cr.delivery.mp.microsoft.com"}
	redhat := []string{"cdn.redhat.com", "subscription.rhsm.redhat.com"}
	fortinet := []string{"update.fortiguard.net", "globalupdate.fortinet.net"}
	groups := []struct {
		name, description, list string
		id                      int64
		bump                    bool
	}{
		{demoText("Linux-Server", "Linux servers"), demoText("Debian in der DMZ und im Servernetz", "Debian in the DMZ and the server network"), "Debian Updates & Security", 0, true},
		{demoText("Windows-Server", "Windows servers"), demoText("Fachverfahren und Dateidienste", "Business applications and file services"), "Windows Update & Delivery Optimization", 0, false},
		{demoText("Datenbanken", "Databases"), "Red Hat Enterprise Linux", "Red Hat Enterprise Linux", 0, false},
		{demoText("Netzwerktechnik", "Network devices"), demoText("Firewalls und Switches", "Firewalls and switches"), "Fortinet FortiGuard & FortiGate Cloud", 0, false},
	}
	for i := range groups {
		g := &groups[i]
		var err error
		if g.id, err = q.CreateGroup(ctx, g.name, g.description, now); err != nil {
			return err
		}
		list, err := q.PresetByName(ctx, g.list)
		if err != nil {
			return err
		}
		if err = q.AddAssignment(ctx, store.GroupTarget(g.id), list.ID, "admin", now); err != nil {
			return err
		}
		if err = q.SetGroupTLSBump(ctx, g.id, g.bump); err != nil {
			return err
		}
	}
	hosts := []demoHost{
		{"198.51.100.21", "web01", 0, debian}, {"198.51.100.22", "web02", 0, debian}, {"198.51.100.23", "mail01", 0, debian}, {"198.51.100.24", "git01", 0, debian},
		{"198.51.100.41", "file01", 1, windows}, {"198.51.100.42", "dc01", 1, windows}, {"198.51.100.43", "app01", 1, windows}, {"198.51.100.44", "print01", 1, windows},
		{"198.51.100.61", "db01", 2, redhat}, {"198.51.100.62", "db02", 2, redhat},
		{"198.51.100.81", "fw-branch01", 3, fortinet}, {"198.51.100.82", "fw-branch02", 3, fortinet},
		{"198.51.100.151", "", -1, debian},
	}
	ids := map[string]int64{}
	for _, h := range hosts {
		id, err := q.CreateClient(ctx, h.address, h.name, now.AddDate(0, 0, -40))
		if err != nil {
			return err
		}
		ids[h.name] = id
		if h.group >= 0 {
			if err = q.SetClientPTR(ctx, id, h.name+".example.org", now.AddDate(1, 0, 0)); err != nil {
				return err
			}
			if err = q.AddMember(ctx, groups[h.group].id, id); err != nil {
				return err
			}
		}
		for day := 34; day >= 0; day-- {
			if h.name == "db02" && day < 9 {
				break // silent since then
			}
			for _, hour := range []int{6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19} {
				date := now.AddDate(0, 0, -day)
				start := time.Date(date.Year(), date.Month(), date.Day(), hour, 0, 0, 0, now.Location())
				count := 3 + d.rnd.Intn(9)
				if h.group < 0 {
					if day > 0 || hour < 12 {
						continue // a new host
					}
					count = 3
				} else if hour == 6 {
					count += 14 // regular update run
				}
				for range count {
					if at := start.Add(time.Duration(d.rnd.Intn(3600)) * time.Second); at.Before(now) {
						d.request(at, h.address, h.targets[d.rnd.Intn(len(h.targets))], 443, h.group < 0)
						if d.rnd.Intn(45) == 0 {
							d.request(at.Add(time.Second), h.address, "telemetry.example.com", 443, true)
						}
					}
				}
			}
		}
	}
	// What the overview reports: a script on web02 and work at night on file01.
	at := func(before time.Duration) time.Time { return now.Add(-before) }
	for i := range 34 {
		d.request(at(95*time.Minute+time.Duration(i)*20*time.Second), "198.51.100.22", fmt.Sprintf("node%02d.unknown.example.net", i%26), 443, true)
	}
	night := time.Date(now.Year(), now.Month(), now.Day(), 3, 0, 0, 0, now.Location())
	for i := range 18 {
		d.request(night.Add(time.Duration(i)*2*time.Minute), "198.51.100.41", windows[i%3], 443, false)
	}
	for i := range 3 {
		d.request(at(50*time.Minute+time.Duration(i)*time.Minute), "198.51.100.22", "203.0.113.200", 8443, true)
	}
	for i, open := range []struct{ address, host string }{{"198.51.100.24", "pypi.org"}, {"198.51.100.24", "files.pythonhosted.org"}, {"198.51.100.21", "download.docker.com"},
		{"198.51.100.43", "download.vendor.example"}, {"198.51.100.61", "yum.postgresql.org"}} {
		for n := range 3 + i {
			d.request(at(time.Duration(4+i*7+n*2)*time.Minute), open.address, open.host, 443, true)
		}
	}
	if err := d.write(ctx); err != nil {
		return err
	}
	if _, err := q.PutRule(ctx, store.ClientTarget(ids["git01"]), rule.Domain, "github.com", rule.Override{}, true, time.Time{}, "admin", now); err != nil {
		return err
	}
	if _, err := q.PutRule(ctx, store.GroupTarget(groups[0].id), rule.Domain, "packages.example.org", rule.Override{}, false, now.Add(9*time.Hour), "admin", now); err != nil {
		return err
	}
	if _, err := q.PutRule(ctx, store.ClientTarget(ids["app01"]), rule.Domain, "sftp.vendor.example", rule.Override{Port: 22, Protocol: rule.ProtocolTunnel}, false, now.Add(20*24*time.Hour), "admin", now); err != nil {
		return err
	}
	if _, err := q.AddIgnored(ctx, store.Target{}, rule.Domain, "telemetry.example.com", demoText("Telemetrie, bleibt blockiert", "Telemetry, stays blocked"), "admin", now); err != nil {
		return err
	}
	if _, err := q.AddTLSException(ctx, rule.Wildcard, ".bank.example", demoText("Zertifikat im Programm hinterlegt", "Certificate pinned in the application"), "admin", now); err != nil {
		return err
	}
	if err := q.ConfirmSetupStep(ctx, stepFirewall, "admin", now.AddDate(0, 0, -30)); err != nil {
		return err
	}
	for i, entry := range []struct{ user, action, details string }{
		{"admin", "group.create", groups[0].name}, {"admin", "assignment.set", "group=1 preset=1 assigned=true"}, {"admin", "setup.confirm", "step=firewall"},
		{"admin", "settings.save", "tab=notifications"}, {"m.muster", "rule.create", "client=4 domain github.com"}, {"m.muster", "ignore.add", "domain telemetry.example.com scope=all"},
		{"system", "notify.send", "it-betrieb@example.org"}, {"admin", "tls.exception.add", "wildcard .bank.example"}, {"m.muster", "rule.create", "group=1 domain packages.example.org"},
		{"system", "notify.send", "it-betrieb@example.org"}, {"admin", "client.alias", `client=4 alias="git01"`},
	} {
		remote := "192.0.2.40"
		if entry.user == "system" {
			remote = ""
		}
		if err := q.AddAudit(ctx, core.AuditEntry{Time: now.Add(-time.Duration(11-i) * 7 * time.Hour), Username: entry.user, RemoteAddr: remote, Action: entry.action, Details: entry.details}); err != nil {
			return err
		}
	}
	_, err := q.CreateUser(ctx, "m.muster", "-", core.RolesOf(core.RoleAdmin), now)
	return err
}

// write stores the log in the order of the time, with the statistics.
func (d *demoSeed) write(ctx context.Context) error {
	slices.SortStableFunc(d.log, func(a, b store.LogEntry) int { return a.Time.Compare(b.Time) })
	for _, entry := range d.log {
		if _, err := d.q.InsertLogEntry(ctx, entry); err != nil {
			return err
		}
		if _, err := d.q.TouchClient(ctx, entry.ClientIP, entry.Time, false); err != nil {
			return err
		}
	}
	return d.q.AddStats(ctx, d.log)
}
