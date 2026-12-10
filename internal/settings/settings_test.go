package settings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.SettingsFile = filepath.Join(t.TempDir(), "settings.yaml")
	cfg.Product.Name = "Proxy Nord"
	cfg.Product.Footer = "IT Nord"
	cfg.Rules.DefaultTTL = 24 * time.Hour
	return cfg
}

func TestFirstLoadCreatesFileFromConfig(t *testing.T) {
	cfg := testConfig(t)
	live, created, err := Load(cfg)
	if err != nil || !created {
		t.Fatalf("Load = %v, created %v", err, created)
	}
	data, err := os.ReadFile(cfg.SettingsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"footer: IT Nord", "default_ttl: 24h", "- 168h", "block_spike:", "factor: 5"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("settings file misses %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "Proxy Nord") {
		t.Errorf("product name written to the settings file:\n%s", data)
	}
	if live.Config().Product.Footer != "IT Nord" {
		t.Error("config not taken over")
	}

	// From now on the file wins over config.yaml, except for the product
	// name, which only config.yaml sets.
	cfg.Product.Footer = "Changed in config.yaml"
	cfg.Product.Name = "Proxy Süd"
	live, created, err = Load(cfg)
	if err != nil || created || live.Config().Product.Footer != "IT Nord" || live.Config().Product.Name != "Proxy Süd" {
		t.Fatalf("second load = %v, created %v, product %+v", err, created, live.Config().Product)
	}
}

func TestDecodeIgnoresProductNameOfEarlierFiles(t *testing.T) {
	values, err := Decode([]byte("product:\n  name: Old\n  footer: Team\n"), FromConfig(config.Defaults()))
	if err != nil || values.Product.Footer != "Team" {
		t.Fatalf("decode = %+v, %v", values.Product, err)
	}
	encoded, err := Encode(values)
	if err != nil || strings.Contains(string(encoded), "Old") {
		t.Fatalf("encoded:\n%s\n%v", encoded, err)
	}
}

func TestSaveValidatesAndDetectsHandEdits(t *testing.T) {
	cfg := testConfig(t)
	live, _, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := live.Values()
	values.Retention.LogDays = 0
	if err := live.Save(values, nil); err == nil {
		t.Error("invalid retention accepted")
	}
	values = live.Values()
	values.UI.DefaultLanguage = "fr"
	if err := live.Save(values, []string{"de", "en"}); err == nil {
		t.Error("unknown language accepted")
	}
	values = live.Values()
	values.Anomalies.FanOut.Destinations = 35
	values.UI.Timezone = "Europe/Berlin"
	if err := live.Save(values, []string{"de", "en"}); err != nil {
		t.Fatal(err)
	}
	if live.Values().Anomalies.FanOut.Destinations != 35 || live.Location().String() != "Europe/Berlin" {
		t.Error("saved values not current")
	}
	reloaded, _, err := Load(cfg)
	if err != nil || reloaded.Values().Anomalies.FanOut.Destinations != 35 {
		t.Fatalf("saved values not in the file: %v", err)
	}

	if err := os.WriteFile(cfg.SettingsFile, []byte("ui:\n  page_size: 50\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := live.Save(values, nil); !errors.Is(err, ErrChangedOnDisk) {
		t.Errorf("hand edit not detected: %v", err)
	}
}

func TestDecodeRejectsSystemKeys(t *testing.T) {
	for _, content := range []string{
		"sandbox:\n  enabled: false\n",
		"squid:\n  doas: /tmp/x\n",
		"http:\n  tls: false\n",
	} {
		if _, err := Decode([]byte(content), FromConfig(config.Defaults())); err == nil {
			t.Errorf("accepted %q", content)
		}
	}
	values, err := Decode([]byte("ui:\n  page_size: 50\n"), FromConfig(config.Defaults()))
	if err != nil || values.UI.PageSize != 50 || values.UI.LiveRows != 200 {
		t.Fatalf("partial file: %+v, %v", values.UI, err)
	}
}
