// Command patchGate is the web interface and policy engine for an
// allowlist based Squid egress proxy.
package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	_ "time/tzdata" // time zones without /usr/share/zoneinfo inside the sandbox

	"github.com/fromix-de/libgate/cli"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	service := program()
	cli.Program[config.Config]{
		Info: config.Product, Version: version, Load: config.Load, Peek: settings.Format.Peek, Helper: tlscert.RunHelper,
		Serve: service.Serve, Open: service.OpenStore,
		Tools: []cli.Tool{{Name: "parent-proxy", Run: printParentProxy,
			Usage: "read a parent proxy [user:password@]host[:port] from stdin, validate it and print it as squid.parent of config.yaml (used by install.sh)"}},
	}.Main()
}

// printParentProxy reads a parent proxy from in, so that the password does
// not appear in the process list, and prints the lines of squid.parent for
// config.yaml.
func printParentProxy(in io.Reader, out io.Writer) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return fmt.Errorf("read parent proxy: %w", err)
	}
	parent, err := config.ParseParentProxy(strings.TrimRight(line, "\r\n"))
	if err != nil {
		return err
	}
	lines, err := config.ParentProxyYAML(parent)
	if err != nil {
		return err
	}
	_, err = out.Write(lines)
	return err
}
