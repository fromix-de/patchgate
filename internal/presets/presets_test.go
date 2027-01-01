package presets

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// TestSeedAddsNewDefaults checks that a database gets the presets a later
// version adds, once, and keeps its own.
func TestSeedAddsNewDefaults(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now()
	q := db.Q()
	// The first version had two presets. One of them was deleted, and the
	// name of a new one is already taken.
	if err := q.SetMeta(ctx, seededNamesKey, `["Debian Updates & Security","OpenBSD Base, Syspatch & Packages"]`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Debian Updates & Security", "Alpine Linux"} {
		if _, err := q.CreatePreset(ctx, name, "own", now); err != nil {
			t.Fatal(err)
		}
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
	if len(list) != defaultCount-1 {
		t.Fatalf("got %d presets, want all but the deleted one", len(list))
	}
	if _, ok := byName["OpenBSD Base, Syspatch & Packages"]; ok {
		t.Error("the deleted preset was created again")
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
