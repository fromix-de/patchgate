package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaultsAreValid(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadEmptyFileUsesDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Squid.Binary != "/usr/local/sbin/squid" || cfg.Rules.ExpiryCheckInterval != 30*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg.Squid)
	}
}

func TestLoadOverrides(t *testing.T) {
	cfg, err := Load(writeConfig(t, "product:\n  name: Acme Gate\nrules:\n  ttl_choices: [2h]\n  default_ttl: 2h\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Product.Name != "Acme Gate" || cfg.Rules.DefaultTTL != 2*time.Hour {
		t.Fatalf("overrides not applied: %+v %+v", cfg.Product, cfg.Rules)
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"unknown key":      "squid:\n  binari: /x\n",
		"relative path":    "squid:\n  whitelist_dir: etc/squid\n",
		"path with quote":  "squid:\n  whitelist_dir: \"/etc/squid\\\"x\"\n",
		"listen":           "http:\n  listen: localhost\n",
		"default ttl":      "rules:\n  default_ttl: 3h\n",
		"realm":            "auth:\n  realm: 'a\"b'\n",
		"conf file name":   "squid:\n  conf_file_name: ../x.conf\n",
		"negative timeout": "dns:\n  timeout: -1s\n",
		"stats range":      "stats:\n  ranges: [90m]\n",
		"stats too long":   "stats:\n  retention_days: 7\n  ranges: [720h]\n",
		"stats top_n":      "stats:\n  top_n: 1000\n",
		"shutdown zero":    "squid:\n  shutdown_lifetime: 0s\n",
		"shutdown partial": "squid:\n  shutdown_lifetime: 1500ms\n",
	}
	for name, content := range cases {
		if _, err := Load(writeConfig(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "config") {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}

func TestCheckEnvironment(t *testing.T) {
	base := t.TempDir()
	cfg := Defaults()
	cfg.Database.Path = filepath.Join(base, "db", "patchgate.db")
	cfg.Squid.AccessLog = filepath.Join(base, "logs", "access.log")
	cfg.Squid.ConfDir = filepath.Join(base, "conf.d")
	cfg.Squid.WhitelistDir = filepath.Join(base, "whitelists")
	cfg.SettingsFile = filepath.Join(base, "settings", "settings.yaml")

	err := cfg.CheckEnvironment()
	if err == nil || !strings.Contains(err.Error(), "squid.access_log") {
		t.Fatalf("missing directories must be reported, got %v", err)
	}
	for _, dir := range []string{"db", "logs", "conf.d", "whitelists", "settings"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := cfg.CheckEnvironment(); err != nil {
		t.Fatalf("existing directories (log file itself absent) must pass: %v", err)
	}
}

func TestValidateWebListen(t *testing.T) {
	cases := []struct {
		listen string
		tls    bool
		valid  bool
	}{
		{"8443", true, true},
		{"0.0.0.0:8443", true, true},
		{"192.0.2.10:8443", true, true},
		{"[::1]:8443", true, true},
		{"127.0.0.1:8080", false, true},
		{"8080", false, false},
		{"192.0.2.10:8080", false, false},
		{"0", true, false},
		{"70000", true, false},
		{"proxy:8443", true, false},
		{"192.0.2.10:0", true, false},
	}
	for _, c := range cases {
		if err := ValidateWebListen(c.listen, c.tls); (err == nil) != c.valid {
			t.Errorf("%s (tls %v): %v", c.listen, c.tls, err)
		}
	}
	if ListenAddress("8443") != ":8443" || ListenAddress("127.0.0.1:8443") != "127.0.0.1:8443" {
		t.Error("ListenAddress")
	}
}
