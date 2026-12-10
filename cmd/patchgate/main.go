// Command patchGate is the web interface and policy engine for an
// allowlist based Squid egress proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // time zones without /usr/share/zoneinfo inside the sandbox

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
	"github.com/fromix-de/patchgate/internal/validate"
	"github.com/fromix-de/patchgate/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const defaultConfigPath = "/etc/patchgate/config.yaml"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "patchgate:", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", defaultConfigPath, "path of the configuration file")
	hashPassword := flag.Bool("hash-password", false, "read a password from the terminal or stdin and print its bcrypt hash")
	createUser := flag.String("create-user", "", "create a web interface user with this name (password from terminal or stdin)")
	role := flag.String("role", string(store.RoleAdmin), "role for -create-user: admin or viewer")
	checkConfig := flag.Bool("check-config", false, "validate the configuration file and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return nil
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if args := flag.Args(); len(args) > 0 {
		// "patchgate -config <file> tls <action>": the certificate helper,
		// started by the service through doas.
		if len(args) != 2 || args[0] != "tls" {
			return fmt.Errorf("unknown command %q", strings.Join(args, " "))
		}
		return tlscert.RunHelper(cfg, args[1], os.Stdin, os.Stdout)
	}
	// The password length can be changed in the web interface.
	toolCfg, err := settings.Peek(cfg)
	if err != nil {
		return err
	}
	switch {
	case *checkConfig:
		if err := cfg.CheckEnvironment(); err != nil {
			return err
		}
		fmt.Println("configuration OK")
		return nil
	case *hashPassword:
		return printPasswordHash(toolCfg)
	case *createUser != "":
		return addUser(toolCfg, *createUser, *role)
	default:
		return serve(cfg)
	}
}

func printPasswordHash(cfg config.Config) error {
	password, err := readPassword("Password: ", cfg.Auth.MinPasswordLength)
	if err != nil {
		return err
	}
	hash, err := web.HashPassword(password, cfg.Auth.BcryptCost)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func addUser(cfg config.Config, name, roleName string) error {
	username, err := validate.Username(name)
	if err != nil {
		return err
	}
	role, err := store.ParseRole(roleName)
	if err != nil {
		return err
	}
	password, err := readPassword("Password for "+username+": ", cfg.Auth.MinPasswordLength)
	if err != nil {
		return err
	}
	hash, err := web.HashPassword(password, cfg.Auth.BcryptCost)
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := store.Open(ctx, cfg.Database.Path, cfg.Database.BusyTimeout)
	if err != nil {
		return err
	}
	_, createErr := db.Q().CreateUser(ctx, username, hash, role, time.Now())
	if errors.Is(createErr, store.ErrConflict) {
		createErr = fmt.Errorf("user %q already exists", username)
	}
	if err := errors.Join(createErr, db.Close()); err != nil {
		return err
	}
	fmt.Printf("user %s (%s) created\n", username, role)
	return nil
}

func serve(cfg config.Config) error {
	if os.Geteuid() == 0 {
		return errors.New("refusing to run as root; start the service as its own unprivileged user")
	}
	if err := cfg.CheckEnvironment(); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := newApplication(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer app.close()
	logger.Info("patchGate started", "version", version, "listen", cfg.HTTP.Listen, "modules", app.modules.Names())
	return app.run(ctx)
}
