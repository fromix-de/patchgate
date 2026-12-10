package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// webServer serves the web interface on one listener at a time. Rebind
// moves it to another address while the process keeps running.
type webServer struct {
	server          *http.Server
	tls             bool
	shutdownTimeout time.Duration
	logger          *slog.Logger

	mu      sync.Mutex
	current net.Listener
	retired map[net.Listener]bool
	failed  chan error
}

func newWebServer(server *http.Server, useTLS bool, shutdownTimeout time.Duration, logger *slog.Logger) *webServer {
	return &webServer{server: server, tls: useTLS, shutdownTimeout: shutdownTimeout, logger: logger,
		retired: map[net.Listener]bool{}, failed: make(chan error, 1)}
}

// Listen opens the first listener. It runs before the sandbox is applied.
func (w *webServer) Listen(listen string) error {
	listener, err := net.Listen("tcp", config.ListenAddress(listen))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	w.current = listener
	return nil
}

// Run serves until ctx is cancelled or a listener fails.
func (w *webServer) Run(ctx context.Context) error {
	w.mu.Lock()
	go w.serve(w.current)
	w.mu.Unlock()
	select {
	case err := <-w.failed:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), w.shutdownTimeout)
	defer cancel()
	if err := w.server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// Rebind moves the web interface to listen. The new address is opened
// first; open connections on the old one are kept until they end. When the
// port stays the same and the address conflicts with the old listener, the
// old one is closed first and reopened if the new address fails.
func (w *webServer) Rebind(listen string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	old := w.current
	listener, err := net.Listen("tcp", config.ListenAddress(listen))
	if err != nil && errors.Is(err, syscall.EADDRINUSE) && samePort(old.Addr(), listen) {
		w.retire(old)
		if listener, err = net.Listen("tcp", config.ListenAddress(listen)); err != nil {
			return errors.Join(err, w.reopen(old.Addr().String()))
		}
	} else if err != nil {
		return err
	} else {
		w.retire(old)
	}
	w.current = listener
	go w.serve(listener)
	w.logger.Info("web interface listening", "address", listener.Addr().String())
	return nil
}

// retire closes listener; its Serve call ends without an error.
func (w *webServer) retire(listener net.Listener) {
	w.retired[listener] = true
	if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		w.logger.Warn("closing web listener failed", "error", err)
	}
}

// reopen restores the previous listener after a failed rebind.
func (w *webServer) reopen(address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		err = fmt.Errorf("reopen %s: %w", address, err)
		w.fail(err)
		return err
	}
	w.current = listener
	go w.serve(listener)
	return nil
}

func (w *webServer) serve(listener net.Listener) {
	var err error
	if w.tls {
		err = w.server.ServeTLS(listener, "", "")
	} else {
		err = w.server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return
	}
	w.mu.Lock()
	retired := w.retired[listener]
	delete(w.retired, listener)
	w.mu.Unlock()
	if retired {
		return
	}
	w.fail(fmt.Errorf("serve: %w", err))
}

func (w *webServer) fail(err error) {
	select {
	case w.failed <- err:
	default:
	}
}

// samePort reports whether listen uses the port of address.
func samePort(address net.Addr, listen string) bool {
	tcp, ok := address.(*net.TCPAddr)
	if !ok {
		return false
	}
	_, port, err := net.SplitHostPort(config.ListenAddress(listen))
	return err == nil && port == strconv.Itoa(tcp.Port)
}

// webTLSConfig is the TLS configuration of the web interface. The
// certificate comes from certificates, so that it can be replaced while
// the server runs.
func webTLSConfig(certificates *tlscert.WebStore) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certificates.GetCertificate}
}
