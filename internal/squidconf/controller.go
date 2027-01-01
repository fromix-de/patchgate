package squidconf

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/doas"
)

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
	_, err := doas.Run(ctx, doas.Command{Doas: c.Doas, Args: c.Arguments(action), Timeout: c.Timeout, Label: "squid -k " + action})
	return err
}
