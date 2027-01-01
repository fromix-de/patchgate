package main

import (
	"log/slog"
	"testing"

	"github.com/fromix-de/libgate/module"
	"github.com/fromix-de/patchgate/internal/config"
)

// TestStandaloneInstallationHasNoModules: only gateOS enables modules, in the
// block "modules" of the example.
func TestStandaloneInstallationHasNoModules(t *testing.T) {
	cfg, err := config.Load("../../deploy/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	set, err := module.Load(cfg.Modules, module.Env{Logger: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Routes()) != 0 || len(set.SandboxPaths()) != 0 {
		t.Fatalf("unexpected modules or additional paths: %v", set.Names())
	}
}
