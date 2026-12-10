package presets

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// defaultCount is the number of built-in default presets.
const defaultCount = 26

func TestDefaultPresetsAreValid(t *testing.T) {
	document, err := Decode(bytes.NewReader(defaultPresets), YAML, int64(len(defaultPresets)))
	if err != nil {
		t.Fatal(err)
	}
	if len(document.Presets) != defaultCount {
		t.Fatalf("got %d default presets", len(document.Presets))
	}
}

func TestSeedOnceAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	now := time.Now()
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	list, err := db.Q().ListPresets(ctx)
	if err != nil || len(list) != defaultCount {
		t.Fatalf("presets = %v, %v", list, err)
	}
	if err := db.Q().DeletePreset(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	list, err = db.Q().ListPresets(ctx)
	if err != nil || len(list) != defaultCount-1 {
		t.Fatalf("deleted preset was re-seeded: %v, %v", list, err)
	}

	for _, format := range []Format{JSON, YAML} {
		document, err := Export(ctx, db.Q())
		if err != nil {
			t.Fatal(err)
		}
		var buffer bytes.Buffer
		if err := Encode(&buffer, document, format); err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(&buffer, format, 1<<20)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(decoded.Presets) != len(document.Presets) {
			t.Fatalf("%s: round trip lost presets", format)
		}
	}
}

func TestDecodeRejectsInvalidDocuments(t *testing.T) {
	cases := map[string]string{
		"bad kind":      `{"presets":[{"name":"x","rules":[{"kind":"regex","value":"a"}]}]}`,
		"bad value":     `{"presets":[{"name":"x","rules":[{"kind":"domain","value":"a b"}]}]}`,
		"injection":     `{"presets":[{"name":"x","rules":[{"kind":"domain","value":"a.com\nhttp_access allow all"}]}]}`,
		"unknown field": `{"presets":[{"name":"x","rules":[],"extra":1}]}`,
		"duplicate":     `{"presets":[{"name":"x","rules":[]},{"name":"x","rules":[]}]}`,
		"bad name":      `{"presets":[{"name":"","rules":[]}]}`,
		"both tls":      `{"presets":[{"name":"x","no_tls_inspection":true,"always_tls_inspection":true,"rules":[]}]}`,
	}
	for name, content := range cases {
		if _, err := Decode(strings.NewReader(content), JSON, 1<<20); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Decode(strings.NewReader(`{"presets":[]}`), JSON, 5); err == nil {
		t.Error("size limit not enforced")
	}
}

func TestTLSModeRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	document, err := Decode(strings.NewReader(`{"presets":[
		{"name":"always","always_tls_inspection":true,"rules":[{"kind":"domain","value":"a.example"}]},
		{"name":"never","no_tls_inspection":true,"rules":[]},
		{"name":"plain","rules":[]}]}`), JSON, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := Import(ctx, db.Q(), document, time.Now()); err != nil {
		t.Fatal(err)
	}
	exported, err := Export(ctx, db.Q())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]bool{"always": {false, true}, "never": {true, false}, "plain": {false, false}}
	for _, preset := range exported.Presets {
		if got := [2]bool{preset.NoTLSInspection, preset.AlwaysTLSInspection}; got != want[preset.Name] {
			t.Errorf("%s: no/always = %v, want %v", preset.Name, got, want[preset.Name])
		}
	}
}

// TestSeedAddsNewDefaultsToOldDatabases checks that a database seeded by an
// older version gets the presets added since, once, and keeps its own.
func TestSeedAddsNewDefaultsToOldDatabases(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now()
	q := db.Q()
	// State of an older version: seeded once, one legacy preset deleted,
	// one new default name already taken by an own preset.
	if err := q.SetMeta(ctx, seededMetaKey, now.UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreatePreset(ctx, "Debian Updates & Security", "own", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreatePreset(ctx, "Alpine Linux", "own", now); err != nil {
		t.Fatal(err)
	}
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	list, err := q.ListPresets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]store.Preset{}
	for _, preset := range list {
		byName[preset.Name] = preset
	}
	// 2 own presets + all defaults except the 3 legacy ones and Alpine.
	if len(list) != 2+defaultCount-len(legacySeeded)-1 {
		t.Fatalf("got %d presets", len(list))
	}
	if _, ok := byName["OpenBSD Base, Syspatch & Packages"]; ok {
		t.Error("deleted legacy preset was recreated")
	}
	if byName["Alpine Linux"].Description != "own" || byName["Debian Updates & Security"].Description != "own" {
		t.Error("existing preset was replaced")
	}
	if !byName["Oracle Solaris 11"].NoBump {
		t.Error("Solaris preset is not set to never inspect")
	}
	if err := q.DeletePreset(ctx, byName["Fedora"].ID); err != nil {
		t.Fatal(err)
	}
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	if again, _ := q.ListPresets(ctx); len(again) != len(list)-1 {
		t.Errorf("second seed changed the presets: %d", len(again))
	}
}

func TestSeedDropsDebianCloudFrontOnce(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now()
	q := db.Q()
	if err := q.SetMeta(ctx, seededMetaKey, now.UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	id, err := q.CreatePreset(ctx, "Debian Updates & Security", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct{ value, note string }{
		{".debian.org", ""}, {".cloudfront.net", "Debian CDN Mirror"},
	} {
		if err := q.AddPresetRule(ctx, id, rule.Wildcard, entry.value, entry.note, now); err != nil {
			t.Fatal(err)
		}
	}
	values := func() []string {
		entries, err := q.PresetRules(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, entry := range entries {
			out = append(out, entry.Value)
		}
		return out
	}
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	if got := values(); len(got) != 1 || got[0] != ".debian.org" {
		t.Fatalf("after cleanup: %v", got)
	}
	// An entry the admin adds again later stays.
	if err := q.AddPresetRule(ctx, id, rule.Wildcard, ".cloudfront.net", "Debian CDN Mirror", now); err != nil {
		t.Fatal(err)
	}
	if err := SeedOnce(ctx, db, "", now); err != nil {
		t.Fatal(err)
	}
	if got := values(); len(got) != 2 {
		t.Fatalf("cleanup ran twice: %v", got)
	}
}
