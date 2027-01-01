package tlscert

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/certhelper"
)

// Client calls the certificate helper and keeps the state it reported last.
type Client struct {
	*certhelper.Client[Status]
}

// NewClient returns a client of the helper that reads the configuration file
// at configPath.
func NewClient(run certhelper.Runner, configPath string) *Client {
	return &Client{certhelper.NewClient[Status](run, configPath, reasons...)}
}

// Doas returns the runner that starts helper as root.
func Doas(path, helper string) certhelper.Runner {
	return certhelper.Doas(path, helper, helperTimeout+10*time.Second)
}

// Status asks the helper for the current state.
func (c *Client) Status(ctx context.Context) (Status, error) {
	return c.Call(ctx, ActionStatus, nil)
}

// CachedOrFetch returns the cached status, fetching it once when there is
// none or it is older than maxAge.
func (c *Client) CachedOrFetch(ctx context.Context, maxAge time.Duration, now time.Time) (Status, error) {
	if status, ok := c.Cached(); ok && now.Sub(status.CheckedAt) < maxAge {
		return status, nil
	}
	return c.Status(ctx)
}

// CreateCSR creates a new pending key and CSR.
func (c *Client) CreateCSR(ctx context.Context, request cert.CSRRequest) (Status, error) {
	if err := request.Validate(); err != nil {
		return Status{}, err
	}
	return c.Call(ctx, ActionCSR, request)
}

// CreateCA creates a local root CA for the local_ca mode.
func (c *Client) CreateCA(ctx context.Context, request cert.CARequest) (Status, error) {
	if err := request.Validate(); err != nil {
		return Status{}, err
	}
	return c.Call(ctx, ActionCA, request)
}

// Install installs a signed certificate for the pending key.
func (c *Client) Install(ctx context.Context, certPEM []byte) (Status, error) {
	return c.Call(ctx, ActionInstall, InstallRequest{Certificate: string(certPEM)})
}

// Discard removes the pending key and CSR.
func (c *Client) Discard(ctx context.Context) (Status, error) {
	return c.Call(ctx, ActionDiscard, nil)
}

// Restart restarts Squid. resetCertDB empties the cache of generated host
// certificates; it is needed while TLS inspection is in effect. listen is the
// address from the configuration; if Squid can not use it, the error wraps
// ErrListen.
func (c *Client) Restart(ctx context.Context, resetCertDB bool, listen string) (Status, error) {
	return c.Call(ctx, ActionRestart, RestartRequest{ResetCertDB: resetCertDB, Listen: listen})
}
