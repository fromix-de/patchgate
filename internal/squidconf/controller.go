package squidconf

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const maxCommandOutput = 4096

// DoasController runs Squid through doas(1). Commands are executed directly
// with an explicit argument list, never through a shell.
type DoasController struct {
	Doas       string
	Squid      string
	MainConfig string // optional -f argument; empty uses Squid's default
	Timeout    time.Duration
}

// Parse runs "squid -k parse".
func (c DoasController) Parse(ctx context.Context) error {
	return c.run(ctx, "parse")
}

// Reconfigure runs "squid -k reconfigure".
func (c DoasController) Reconfigure(ctx context.Context) error {
	return c.run(ctx, "reconfigure")
}

// Arguments returns the doas arguments for action; install scripts use the
// same list to generate matching doas.conf rules.
func (c DoasController) Arguments(action string) []string {
	args := []string{"-n", c.Squid}
	if c.MainConfig != "" {
		args = append(args, "-f", c.MainConfig)
	}
	return append(args, "-k", action)
}

func (c DoasController) run(ctx context.Context, action string) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	command := exec.CommandContext(ctx, c.Doas, c.Arguments(action)...)
	command.Env = []string{}
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Run(); err != nil {
		return fmt.Errorf("squid -k %s: %w: %s", action, err, truncate(output.String()))
	}
	return nil
}

func truncate(output string) string {
	output = strings.TrimSpace(output)
	if len(output) > maxCommandOutput {
		return output[:maxCommandOutput] + " ..."
	}
	return output
}
