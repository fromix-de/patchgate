package module

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/entitlement"
	"github.com/fromix-de/patchgate/internal/sandbox"
	"github.com/fromix-de/patchgate/internal/store"
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

var (
	registryMu sync.Mutex
	factories  = map[string]Factory{}
)

// Register makes a module available. It is called from init functions and
// panics on programming errors (invalid or duplicate names).
func Register(name string, factory Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if !namePattern.MatchString(name) {
		panic(fmt.Sprintf("module: invalid module name %q", name))
	}
	if _, exists := factories[name]; exists {
		panic(fmt.Sprintf("module: duplicate module %q", name))
	}
	factories[name] = factory
}

// Available returns the names of all compiled-in modules.
func Available() []string {
	registryMu.Lock()
	defer registryMu.Unlock()
	names := make([]string, 0, len(factories))
	for name := range factories {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Set holds the active modules.
type Set struct {
	modules []Module
}

// Load creates and initialises every module enabled in configs.
func Load(configs map[string]config.ModuleConfig, base Env) (*Set, error) {
	names := make([]string, 0, len(configs))
	for name := range configs {
		names = append(names, name)
	}
	sort.Strings(names)
	set := &Set{}
	for _, name := range names {
		settings := configs[name]
		if !settings.Enabled {
			continue
		}
		instance, err := create(name, base.Entitlements)
		if err != nil {
			return nil, err
		}
		env := base
		env.Logger = base.Logger.With("module", name)
		env.decode = settingsDecoder(settings.Settings)
		if err := instance.Init(env); err != nil {
			return nil, fmt.Errorf("init module %s: %w", name, err)
		}
		set.modules = append(set.modules, instance)
	}
	return set, nil
}

func create(name string, checker entitlement.Checker) (Module, error) {
	registryMu.Lock()
	factory, ok := factories[name]
	registryMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("module %q is configured but not compiled in", name)
	}
	if !checker.Allows(entitlement.ModuleFeature(name)) {
		return nil, fmt.Errorf("module %q is not enabled for this installation", name)
	}
	instance := factory()
	if instance.Name() != name {
		return nil, fmt.Errorf("module registered as %q reports name %q", name, instance.Name())
	}
	return instance, nil
}

func settingsDecoder(node yaml.Node) func(any) error {
	return func(target any) error {
		if node.Kind == 0 {
			return nil
		}
		encoded, err := yaml.Marshal(&node)
		if err != nil {
			return fmt.Errorf("encode module settings: %w", err)
		}
		decoder := yaml.NewDecoder(bytes.NewReader(encoded))
		decoder.KnownFields(true)
		if err := decoder.Decode(target); err != nil {
			return fmt.Errorf("decode module settings: %w", err)
		}
		return nil
	}
}

// Names returns the names of the active modules.
func (s *Set) Names() []string {
	names := make([]string, 0, len(s.modules))
	for _, instance := range s.modules {
		names = append(names, instance.Name())
	}
	return names
}

// SquidDirectives collects the directives of all modules.
func (s *Set) SquidDirectives(ctx context.Context) ([]string, error) {
	var directives []string
	for _, instance := range s.modules {
		provider, ok := instance.(DirectiveProvider)
		if !ok {
			continue
		}
		lines, err := provider.SquidDirectives(ctx)
		if err != nil {
			return nil, fmt.Errorf("module %s directives: %w", instance.Name(), err)
		}
		directives = append(directives, lines...)
	}
	return directives, nil
}

// ObserveLog forwards stored entries to all log observers.
func (s *Set) ObserveLog(ctx context.Context, entries []store.LogEntry) {
	for _, instance := range s.modules {
		if observer, ok := instance.(LogObserver); ok {
			observer.ObserveLog(ctx, entries)
		}
	}
}

// RunAll starts all runners and returns when every runner has stopped. The
// first error (other than cancellation) is returned.
func (s *Set) RunAll(ctx context.Context) error {
	var group sync.WaitGroup
	errs := make(chan error, len(s.modules))
	for _, instance := range s.modules {
		runner, ok := instance.(Runner)
		if !ok {
			continue
		}
		group.Add(1)
		go func(name string) {
			defer group.Done()
			if err := runner.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				errs <- fmt.Errorf("module %s: %w", name, err)
			}
		}(instance.Name())
	}
	group.Wait()
	close(errs)
	return <-errs
}

// NamedRoutes pairs routes with the module that provides them.
type NamedRoutes struct {
	Module string
	Routes []Route
}

// Routes returns the HTTP routes of all modules.
func (s *Set) Routes() []NamedRoutes {
	var result []NamedRoutes
	for _, instance := range s.modules {
		if provider, ok := instance.(RouteProvider); ok {
			result = append(result, NamedRoutes{Module: instance.Name(), Routes: provider.Routes()})
		}
	}
	return result
}

// Translations returns the translation file systems of all modules.
func (s *Set) Translations() []fs.FS {
	var result []fs.FS
	for _, instance := range s.modules {
		if provider, ok := instance.(TranslationProvider); ok {
			result = append(result, provider.Translations())
		}
	}
	return result
}

// SandboxPaths returns the additional paths requested by modules.
func (s *Set) SandboxPaths() []sandbox.Path {
	var result []sandbox.Path
	for _, instance := range s.modules {
		if provider, ok := instance.(SandboxPathProvider); ok {
			result = append(result, provider.SandboxPaths()...)
		}
	}
	return result
}
