package tlscert

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/certhelper"
	core "github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/rootfile"
	"github.com/fromix-de/patchgate/internal/config"
)

// Helper actions, the last argument of "patchgate tls <action>". Each one
// needs its own doas.conf rule.
const (
	ActionStatus  = "status"
	ActionCSR     = "csr"
	ActionInstall = "install"
	ActionDiscard = "discard"
	ActionCA      = "ca"
	ActionRestart = "restart"
)

// Actions lists every helper action.
var Actions = []string{ActionStatus, ActionCSR, ActionInstall, ActionDiscard, ActionCA, ActionRestart}

// RestartRequest is the input of the restart action.
type RestartRequest struct {
	// ResetCertDB empties and recreates Squid's cache of generated host
	// certificates. It is needed when TLS inspection is in effect.
	ResetCertDB bool `json:"reset_cert_db"`
	// Listen is the proxy address, "port" or "ip:port".
	Listen string `json:"listen"`
}

// ErrListen reports a proxy address that Squid can not open.
var ErrListen = errors.New("squid cannot open the proxy address")

// reasons are the errors the client recognises in the answer of the helper.
var reasons = append([]error{ErrListen}, cert.RefusalReasons...)

const (
	helperTimeout   = 2 * time.Minute // a restart waits for rcctl stop and start
	startTimeout    = time.Minute     // of the start alone, when the time above is up
	defaultSquidCfg = "/etc/squid/squid.conf"
)

// RunHelper executes one action as root and writes the answer to out. Errors
// of the action are part of the answer; the returned error is for failures
// to answer at all.
func RunHelper(cfg config.Config, action string, in io.Reader, out io.Writer) error {
	owner, err := certhelper.LookupOwner(cfg.TLS.SquidUser)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
	defer cancel()
	h := helper{cfg: cfg.TLS, squid: cfg.Squid, owner: owner, now: time.Now()}
	var actionErr error
	switch action {
	case ActionStatus:
	case ActionCSR:
		actionErr = h.createCSR(in)
	case ActionInstall:
		actionErr = h.install(ctx, in)
	case ActionDiscard:
		actionErr = h.pending().Discard()
	case ActionCA:
		actionErr = h.createCA(ctx, in)
	case ActionRestart:
		actionErr = h.restart(ctx, in)
	default:
		return fmt.Errorf("unknown tls action %q", action)
	}
	return certhelper.Answer(out, h.status(), actionErr, reasons...)
}

type helper struct {
	cfg   config.TLSInspection
	squid config.Squid
	owner certhelper.Owner // the account of Squid
	now   time.Time
}

// modeDir is the directory of a mode managed in the web interface.
func (h helper) modeDir(mode string) string { return filepath.Join(h.cfg.Dir, mode) }

// pending are the files of an open CSR.
func (h helper) pending() cert.PendingFiles {
	dir := h.modeDir(config.TLSModeCSR)
	return cert.PendingFiles{Key: filepath.Join(dir, "pending.key"), CSR: filepath.Join(dir, "pending.csr")}
}

// status inspects the certificates of all modes, an open CSR and Squid's
// main configuration.
func (h helper) status() Status {
	status := Status{Modes: map[string]ModeStatus{}, CheckedAt: h.now}
	for _, mode := range config.TLSModes {
		status.Modes[mode] = h.modeStatus(mode)
	}
	var err error
	if status.Pending, err = h.pending().Read(); err != nil {
		mode := status.Modes[config.TLSModeCSR]
		mode.Problem = err.Error()
		status.Modes[config.TLSModeCSR] = mode
	}
	status.PortLines = h.mainConfigPortLines()
	status.CertDBMissing = certDBMissing(h.cfg.CertDB)
	return status
}

// modeStatus inspects the files of one mode. A missing certificate file is
// not a problem: the mode is just not set up.
func (h helper) modeStatus(mode string) ModeStatus {
	certFile, keyFile := h.cfg.ModeFiles(mode)
	status := ModeStatus{CertFile: certFile, KeyFile: keyFile}
	certData, err := rootfile.ReadLimited(certFile, cert.MaxPEMBytes)
	if errors.Is(err, os.ErrNotExist) {
		return status
	}
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	var keyData []byte
	if keyFile != "" {
		if keyData, err = rootfile.ReadLimited(keyFile, cert.MaxPEMBytes); err != nil {
			status.Problem = err.Error()
			return status
		}
	}
	certificate, checks, err := cert.Inspect(certData, keyData, h.now)
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	status.Found, status.Cert = true, certificate
	keyPath := certFile
	if keyFile != "" {
		keyPath = keyFile
	}
	status.Checks = append(checks, h.keyPermissions(keyPath))
	return status
}

func (h helper) keyPermissions(path string) cert.Check {
	check := cert.Check{Name: cert.CheckKeyPerms}
	info, err := os.Stat(path)
	if err != nil {
		check.Detail = err.Error()
		return check
	}
	owner, ok := rootfile.Owner(info)
	check.OK = info.Mode().Perm()&0o077 == 0 && ok && owner == h.owner.UID
	check.Detail = fmt.Sprintf("%s %04o", h.cfg.SquidUser, info.Mode().Perm())
	return check
}

// mainConfigPortLines returns the http_port and https_port lines of Squid's
// main configuration. A read error is reported as a line of its own, so
// that it is visible next to the port lines.
func (h helper) mainConfigPortLines() []string {
	path := h.squid.MainConfig
	if path == "" {
		path = defaultSquidCfg
	}
	data, err := rootfile.ReadLimited(path, 1<<20)
	if err != nil {
		return []string{"# " + err.Error()}
	}
	return portLines(string(data))
}

// portLines returns the http_port and https_port lines of a Squid
// configuration. Continuation lines ending in a backslash are joined;
// comments are skipped.
func portLines(conf string) []string {
	var logical []string
	var current strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(conf))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		if before, ok := strings.CutSuffix(line, "\\"); ok {
			current.WriteString(before + " ")
			continue
		}
		current.WriteString(line)
		logical = append(logical, current.String())
		current.Reset()
	}
	var ports []string
	for _, line := range logical {
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == "http_port" || fields[0] == "https_port") {
			ports = append(ports, strings.Join(fields, " "))
		}
	}
	return ports
}

// createCSR writes a new pending key and CSR. An existing pending pair is
// replaced; the active certificate stays untouched.
func (h helper) createCSR(in io.Reader) error {
	var request cert.CSRRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	keyPEM, csrPEM, err := cert.NewCSR(request)
	if err != nil {
		return err
	}
	if err := certhelper.MakeDirs(h.owner.GID, h.cfg.Dir, h.modeDir(config.TLSModeCSR)); err != nil {
		return err
	}
	return h.pending().Write(keyPEM, csrPEM, 0)
}

// createCA creates a local root CA and installs it as the certificate of
// the local_ca mode. An existing CA of that mode is replaced.
func (h helper) createCA(ctx context.Context, in io.Reader) error {
	var request cert.CARequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	certPEM, keyPEM, err := cert.NewCA(request, h.now)
	if err != nil {
		return err
	}
	if err := certhelper.MakeDirs(h.owner.GID, h.cfg.Dir, h.modeDir(config.TLSModeLocalCA)); err != nil {
		return err
	}
	return h.installFiles(ctx, config.TLSModeLocalCA, certPEM, keyPEM)
}

// InstallRequest is the input of the install action.
type InstallRequest struct {
	Certificate string `json:"certificate"`
}

// install puts the uploaded certificate and the pending key in place as the
// certificate of the csr mode.
func (h helper) install(ctx context.Context, in io.Reader) error {
	var request InstallRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	keyPEM, err := h.pending().ReadKey()
	if err != nil {
		return err
	}
	certPEM, err := cert.PrepareCA([]byte(request.Certificate), keyPEM, h.now)
	if err != nil {
		return err
	}
	if err := h.installFiles(ctx, config.TLSModeCSR, certPEM, keyPEM); err != nil {
		return err
	}
	return h.pending().Discard()
}

// installFiles writes certificate and key of a mode, readable for Squid
// alone, and checks the Squid configuration. The previous files return when
// the check fails.
func (h helper) installFiles(ctx context.Context, mode string, certPEM, keyPEM []byte) error {
	certFile, keyFile := h.cfg.ModeFiles(mode)
	return rootfile.Replace([]rootfile.File{
		{Path: certFile, Data: certPEM, Mode: 0o400, UID: h.owner.UID, GID: h.owner.GID},
		{Path: keyFile, Data: keyPEM, Mode: 0o400, UID: h.owner.UID, GID: h.owner.GID},
	}, func() error {
		if err := h.squidParse(ctx); err != nil {
			return fmt.Errorf("squid rejected the new certificate, the previous files were restored: %w", err)
		}
		return nil
	})
}

func (h helper) squidArgs(action string) []string {
	var args []string
	if h.squid.MainConfig != "" {
		args = append(args, "-f", h.squid.MainConfig)
	}
	return append(args, "-k", action)
}

func (h helper) squidParse(ctx context.Context) error {
	return rootfile.Run(ctx, h.squid.Binary, h.squidArgs("parse")...)
}

// restart stops Squid and starts it again. On request it first empties the
// cache of generated host certificates (they may be signed by a previous
// CA) and creates it anew. Once stopped, Squid is started again whatever
// fails: with a part of its addresses it is better than no proxy.
func (h helper) restart(ctx context.Context, in io.Reader) error {
	var request RestartRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	if err := config.ValidateProxyListen(request.Listen, false); err != nil {
		return fmt.Errorf("proxy address: %w", err)
	}
	if err := h.squidParse(ctx); err != nil {
		return err
	}
	db := filepath.Clean(h.cfg.CertDB)
	if request.ResetCertDB && strings.Count(db, "/") < 2 {
		return fmt.Errorf("refusing to empty %s", db)
	}
	rtable, err := h.routingTable(ctx)
	if err != nil {
		return err
	}
	if err := rootfile.Run(ctx, h.cfg.Rcctl, "stop", h.cfg.SquidService); err != nil {
		return err
	}
	var errs []error
	if request.ResetCertDB {
		errs = append(errs, h.resetCertDB(ctx, db))
	}
	// "rcctl start" succeeds even if Squid ends right after it because it can
	// not open its address, so the address is tried first.
	errs = append(errs, checkListen(ctx, request.Listen, rtable))
	startCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()
	errs = append(errs, rootfile.Run(startCtx, h.cfg.Rcctl, "start", h.cfg.SquidService))
	return errors.Join(errs...)
}

// routingTable returns the routing table Squid runs in.
func (h helper) routingTable(ctx context.Context) (int, error) {
	output, err := exec.CommandContext(ctx, h.cfg.Rcctl, "get", h.cfg.SquidService, "rtable").Output()
	if err != nil {
		return 0, fmt.Errorf("read the routing table of squid: %w", err)
	}
	rtable, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil {
		return 0, fmt.Errorf("read the routing table of squid: %w", err)
	}
	return rtable, nil
}

// checkListen opens the proxy addresses in a routing table and closes them
// again.
func checkListen(ctx context.Context, listen string, rtable int) error {
	socket := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return setRtable(c, rtable) }}
	for _, address := range core.ListenAddresses(listen) {
		listener, err := socket.Listen(ctx, "tcp", address)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrListen, err)
		}
		if err := listener.Close(); err != nil {
			return err
		}
	}
	return nil
}

// certDBMissing reports whether the certificate cache was never created.
func certDBMissing(db string) bool {
	_, err := os.Stat(filepath.Join(db, "index.txt"))
	return errors.Is(err, os.ErrNotExist)
}

// resetCertDB recreates Squid's certificate cache, owned by Squid's user.
func (h helper) resetCertDB(ctx context.Context, db string) error {
	if err := os.RemoveAll(db); err != nil {
		return err
	}
	if err := rootfile.Run(ctx, h.cfg.Certgen, "-c", "-s", db, "-M", h.cfg.CertDBSize); err != nil {
		return err
	}
	return rootfile.ChownTree(db, h.owner.UID, h.owner.GID)
}
