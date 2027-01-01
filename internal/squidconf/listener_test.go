package squidconf

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/gatectl"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/squidlog"
	"github.com/fromix-de/patchgate/internal/store"
)

func testBump() BumpSettings {
	return BumpSettings{
		CertFile: "/etc/squid/ssl/local_ca/ca.pem", KeyFile: "/etc/squid/ssl/local_ca/ca.key",
		CertMemCacheSize: "16MB", Certgen: "/usr/local/libexec/squid/security_file_certgen",
		CertDB: "/var/squid/ssl_db", CertDBSize: "16MB", CertgenChildren: 5, CABundle: "/etc/ssl/cert.pem",
	}
}

func TestRenderListener(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	plain, err := Render(store.Policy{}, layout, Options{Listen: "3128", TLSPortName: "sg_bump", Bump: testBump(),
		ShutdownLifetime: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(plain[layout.ConfFile])
	if lineIndex(conf, "shutdown_lifetime 3 seconds") < 0 {
		t.Errorf("shutdown_lifetime missing:\n%s", conf)
	}
	if lineIndex(conf, "http_port 3128") < 0 || strings.Contains(conf, "ssl-bump") || strings.Contains(conf, "sslcrtd") {
		t.Errorf("plain port:\n%s", conf)
	}

	options := Options{Listen: "192.0.2.10:3128", TLSInspection: true, TLSPortName: "sg_bump", Bump: testBump()}
	bumped, err := Render(store.Policy{}, layout, options)
	if err != nil {
		t.Fatal(err)
	}
	conf = string(bumped[layout.ConfFile])
	for _, line := range []string{
		"http_port 192.0.2.10:3128 ssl-bump name=sg_bump tls-cert=/etc/squid/ssl/local_ca/ca.pem tls-key=/etc/squid/ssl/local_ca/ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB",
		"sslcrtd_program /usr/local/libexec/squid/security_file_certgen -s /var/squid/ssl_db -M 16MB",
		"sslcrtd_children 5",
		"tls_outgoing_options cafile=/etc/ssl/cert.pem",
	} {
		if lineIndex(conf, line) < 0 {
			t.Errorf("missing %q in:\n%s", line, conf)
		}
	}

	// With IPv6 each address has a line of its own.
	options.Listen = "192.0.2.10:3128 [2001:db8::10]:3128"
	both, err := Render(store.Policy{}, layout, options)
	if err != nil {
		t.Fatal(err)
	}
	conf = string(both[layout.ConfFile])
	if strings.Count(conf, " ssl-bump name=sg_bump ") != 2 || !strings.Contains(conf, "\nhttp_port [2001:db8::10]:3128 ssl-bump") || strings.Count(conf, "sslcrtd_program") != 1 {
		t.Errorf("two addresses:\n%s", conf)
	}
	marked := strings.Replace(conf, "\nhttp_port ", "\n"+gatectl.ListenMark+"\nhttp_port ", 1)
	if listen, moved := MovedListen(marked); !moved || listen != options.Listen {
		t.Errorf("moved port %q, %v", listen, moved)
	}
	if _, moved := MovedListen(conf); moved {
		t.Error("moved without the mark")
	}
	options.Listen = "192.0.2.10:3128 [2001:db8::10]:3129"
	if _, err := Render(store.Policy{}, layout, options); !errors.Is(err, ErrUnsafeValue) {
		t.Errorf("two ports: %v", err)
	}

	none, err := Render(store.Policy{}, layout, Options{})
	if err != nil || strings.Contains(string(none[layout.ConfFile]), "http_port") {
		t.Errorf("port written without Listen: %v", err)
	}
}

// TestRenderDefaults checks the privacy directives and the access log that
// patchGate writes for every installation.
func TestRenderDefaults(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	files, err := Render(store.Policy{}, layout, NewOptions(config.Defaults(), false, noTexts))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[layout.ConfFile])
	format := lineIndex(conf, "logformat patchgate "+squidlog.Format)
	log := lineIndex(conf, "access_log daemon:/var/squid/logs/access.log logformat=patchgate")
	if format < 0 || log < format {
		t.Errorf("log format must precede the access log:\n%s", conf)
	}
	if lineIndex(conf, "forwarded_for delete") < 0 || lineIndex(conf, "via off") < 0 {
		t.Errorf("privacy directives missing:\n%s", conf)
	}
	const syslog = "access_log syslog:local4.info logformat=patchgate"
	if lineIndex(conf, "logfile_rotate 0") < 0 || lineIndex(conf, syslog) >= 0 {
		t.Errorf("rotation missing or requests sent to syslog by default:\n%s", conf)
	}
	cfg := config.Defaults()
	cfg.Squid.AccessLogSyslog = true
	if files, err = Render(store.Policy{}, layout, NewOptions(cfg, false, noTexts)); err != nil {
		t.Fatal(err)
	}
	conf = string(files[layout.ConfFile])
	if at := lineIndex(conf, syslog); at < lineIndex(conf, "logformat patchgate "+squidlog.Format) ||
		lineIndex(conf, "access_log daemon:/var/squid/logs/access.log logformat=patchgate") < 0 {
		t.Errorf("syslog copy missing or before its format:\n%s", conf)
	}
	if _, err := Render(store.Policy{}, layout, Options{AccessLog: "/var/log/a b"}); !errors.Is(err, ErrUnsafeValue) {
		t.Errorf("unsafe access log accepted: %v", err)
	}
}

func TestRenderListenerRejectsUnsafeValues(t *testing.T) {
	layout := Layout{ConfFile: "/etc/squid/conf.d/patchgate.conf", WhitelistDir: "/w"}
	unsafe := []Options{
		{Listen: "3128 ssl-bump"},
		{Listen: "proxy.example:3128"},
		{Listen: "192.0.2.10:3128", TLSInspection: true, TLSPortName: "sg_bump", Bump: func() BumpSettings {
			bump := testBump()
			bump.CertFile = "/etc/squid/ssl/ca.pem tls-key=/x"
			return bump
		}()},
		{Listen: "192.0.2.10:3128", TLSInspection: true, TLSPortName: "sg_bump", Bump: func() BumpSettings {
			bump := testBump()
			bump.CertgenChildren = 0
			return bump
		}()},
	}
	for _, options := range unsafe {
		if _, err := Render(store.Policy{}, layout, options); !errors.Is(err, ErrUnsafeValue) {
			t.Errorf("%+v accepted: %v", options, err)
		}
	}
}

func TestListenerIgnoresBumpWithoutInspection(t *testing.T) {
	plain := Options{Listen: "3128", Bump: testBump()}
	other := Options{Listen: "3128"}
	if plain.Listener() != other.Listener() {
		t.Error("bump settings change the listener although TLS inspection is off")
	}
	if (Options{Listen: "3128", TLSInspection: true}).Listener() == plain.Listener() {
		t.Error("switching TLS inspection does not change the listener")
	}
}

// noTexts leaves out the error pages.
func noTexts(string) func(string, ...any) string { return nil }
