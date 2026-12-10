package module

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/entitlement"
)

type testModule struct {
	settings struct {
		Directive string `yaml:"directive"`
	}
}

func (m *testModule) Name() string { return "testmod" }

func (m *testModule) Init(env Env) error { return env.DecodeSettings(&m.settings) }

func (m *testModule) SquidDirectives(context.Context) ([]string, error) {
	return []string{m.settings.Directive}, nil
}

type denyAll struct{}

func (denyAll) Allows(entitlement.Feature) bool { return false }

func init() {
	Register("testmod", func() Module { return &testModule{} })
}

func settingsNode(t *testing.T, text string) yaml.Node {
	t.Helper()
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(text), &node); err != nil {
		t.Fatal(err)
	}
	return *node.Content[0]
}

func baseEnv(checker entitlement.Checker) Env {
	return Env{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Entitlements: checker}
}

func TestLoadEnabledModule(t *testing.T) {
	configs := map[string]config.ModuleConfig{
		"testmod": {Enabled: true, Settings: settingsNode(t, "directive: icap_enable on")},
	}
	set, err := Load(configs, baseEnv(entitlement.Unlimited{}))
	if err != nil {
		t.Fatal(err)
	}
	directives, err := set.SquidDirectives(context.Background())
	if err != nil || len(directives) != 1 || directives[0] != "icap_enable on" {
		t.Fatalf("directives = %v, %v", directives, err)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]struct {
		configs map[string]config.ModuleConfig
		checker entitlement.Checker
	}{
		"unknown module":  {map[string]config.ModuleConfig{"missing": {Enabled: true}}, entitlement.Unlimited{}},
		"not entitled":    {map[string]config.ModuleConfig{"testmod": {Enabled: true}}, denyAll{}},
		"unknown setting": {map[string]config.ModuleConfig{"testmod": {Enabled: true, Settings: settingsNode(t, "typo: 1")}}, entitlement.Unlimited{}},
	}
	for name, tc := range cases {
		if _, err := Load(tc.configs, baseEnv(tc.checker)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDisabledModuleIsNotLoaded(t *testing.T) {
	set, err := Load(map[string]config.ModuleConfig{"testmod": {Enabled: false}}, baseEnv(denyAll{}))
	if err != nil || len(set.Names()) != 0 {
		t.Fatalf("names = %v, err = %v", set.Names(), err)
	}
}

func TestRegisterRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"Bad", "testmod", "with-dash"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Register(%q) did not panic", name)
				}
			}()
			Register(name, func() Module { return &testModule{} })
		}()
	}
}
