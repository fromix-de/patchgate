package tlscert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Runner executes the helper with arguments and stdin and returns stdout.
type Runner func(ctx context.Context, args []string, stdin []byte) ([]byte, error)

// Client calls the helper through doas from the unprivileged service and
// caches the last status.
type Client struct {
	run        Runner
	configPath string

	mu     sync.Mutex
	last   Status
	loaded bool
}

// clientTimeout is how long the client waits for the helper. It exceeds
// the helper's own limit: the helper runs as root and can not be killed
// from here, so giving up earlier only loses its result.
const clientTimeout = helperTimeout + 10*time.Second

// NewClient returns a client that runs "doas <helper> -config <file> tls
// <action>".
func NewClient(doas, helper, configPath string) *Client {
	return NewClientWithRunner(configPath, func(ctx context.Context, args []string, stdin []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, clientTimeout)
		defer cancel()
		command := exec.CommandContext(ctx, doas, append([]string{"-n", helper}, args...)...)
		command.Env = []string{}
		command.Stdin = bytes.NewReader(stdin)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := command.Run(); err != nil {
			text := strings.TrimSpace(stderr.String())
			if len(text) > maxOutputBytes {
				text = text[:maxOutputBytes]
			}
			return nil, fmt.Errorf("tls helper: %w: %s", err, text)
		}
		return stdout.Bytes(), nil
	})
}

// NewClientWithRunner returns a client with a custom runner, for tests.
func NewClientWithRunner(configPath string, run Runner) *Client {
	return &Client{run: run, configPath: configPath}
}

func (c *Client) call(ctx context.Context, action string, stdin []byte) (Status, error) {
	output, err := c.run(ctx, []string{"-config", c.configPath, "tls", action}, stdin)
	if err != nil {
		return Status{}, err
	}
	var response Response
	if err := json.NewDecoder(io.LimitReader(bytes.NewReader(output), 1<<20)).Decode(&response); err != nil {
		return Status{}, fmt.Errorf("tls helper answer: %w", err)
	}
	c.mu.Lock()
	c.last, c.loaded = response.Status, true
	c.mu.Unlock()
	if response.Error != "" {
		return response.Status, errors.New(response.Error)
	}
	return response.Status, nil
}

// Status asks the helper for the current state.
func (c *Client) Status(ctx context.Context) (Status, error) {
	return c.call(ctx, ActionStatus, nil)
}

// Cached returns the last known status without calling the helper.
func (c *Client) Cached() (Status, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last, c.loaded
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
func (c *Client) CreateCSR(ctx context.Context, request CSRRequest) (Status, error) {
	if err := request.Validate(); err != nil {
		return Status{}, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return Status{}, err
	}
	return c.call(ctx, ActionCSR, body)
}

// CreateCA creates a local root CA for the local_ca mode.
func (c *Client) CreateCA(ctx context.Context, request CARequest) (Status, error) {
	if err := request.Validate(); err != nil {
		return Status{}, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return Status{}, err
	}
	return c.call(ctx, ActionCA, body)
}

// Install installs a signed certificate for the pending key.
func (c *Client) Install(ctx context.Context, certPEM []byte) (Status, error) {
	if len(certPEM) > maxPEMBytes {
		return Status{}, errors.New("the upload is too large")
	}
	return c.call(ctx, ActionInstall, certPEM)
}

// Discard removes the pending key and CSR.
func (c *Client) Discard(ctx context.Context) (Status, error) {
	return c.call(ctx, ActionDiscard, nil)
}

// Restart restarts Squid. resetCertDB empties the cache of generated host
// certificates; it is needed while TLS inspection is in effect.
func (c *Client) Restart(ctx context.Context, resetCertDB bool) (Status, error) {
	body, err := json.Marshal(RestartRequest{ResetCertDB: resetCertDB})
	if err != nil {
		return Status{}, err
	}
	return c.call(ctx, ActionRestart, body)
}
