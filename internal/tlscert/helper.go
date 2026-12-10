package tlscert

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
}

// Response is the helper's answer on stdout.
type Response struct {
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
}

const (
	helperTimeout   = 2 * time.Minute // a restart waits for rcctl stop and start
	maxOutputBytes  = 4096
	defaultSquidCfg = "/etc/squid/squid.conf"
)

// RunHelper executes one action as root and writes the JSON response to out.
// Errors of the action are reported inside the response; the returned error
// is for failures to answer at all.
func RunHelper(cfg config.Config, action string, in io.Reader, out io.Writer) error {
	if !runningAsRoot() {
		return errors.New("the tls helper must run as root (through doas)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
	defer cancel()
	h := helper{cfg: cfg.TLS, squid: cfg.Squid, now: time.Now()}
	var actionErr error
	switch action {
	case ActionStatus:
	case ActionCSR:
		actionErr = h.createCSR(in)
	case ActionInstall:
		actionErr = h.install(ctx, in)
	case ActionDiscard:
		actionErr = h.discard()
	case ActionCA:
		actionErr = h.createCA(ctx, in)
	case ActionRestart:
		actionErr = h.restart(ctx, in)
	default:
		return fmt.Errorf("unknown tls action %q", action)
	}
	response := Response{Status: h.status()}
	if actionErr != nil {
		response.Error = actionErr.Error()
	}
	return json.NewEncoder(out).Encode(response)
}

type helper struct {
	cfg   config.TLSInspection
	squid config.Squid
	now   time.Time
}

// modeDir is the directory of a mode managed in the web interface.
func (h helper) modeDir(mode string) string { return filepath.Join(h.cfg.Dir, mode) }
func (h helper) pendingKeyPath() string {
	return filepath.Join(h.modeDir(config.TLSModeCSR), pendingKeyName)
}
func (h helper) pendingCSRPath() string {
	return filepath.Join(h.modeDir(config.TLSModeCSR), pendingCSRName)
}

// status inspects the certificates of all modes, an open CSR and Squid's
// main configuration.
func (h helper) status() Status {
	status := Status{Modes: map[string]ModeStatus{}, Pending: h.pending(), CheckedAt: h.now}
	for _, mode := range config.TLSModes {
		status.Modes[mode] = h.modeStatus(mode)
	}
	status.PortLines = h.mainConfigPortLines()
	return status
}

// modeStatus inspects the files of one mode. A missing certificate file is
// not a problem: the mode is just not set up.
func (h helper) modeStatus(mode string) ModeStatus {
	certFile, keyFile := h.cfg.ModeFiles(mode)
	status := ModeStatus{CertFile: certFile, KeyFile: keyFile}
	certData, err := readLimited(certFile)
	if errors.Is(err, os.ErrNotExist) {
		return status
	}
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	var keyData []byte
	if keyFile != "" {
		if keyData, err = readLimited(keyFile); err != nil {
			status.Problem = err.Error()
			return status
		}
	}
	cert, checks, err := Inspect(certData, keyData, h.now)
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	status.Found, status.Cert = true, cert
	keyPath := certFile
	if keyFile != "" {
		keyPath = keyFile
	}
	status.Checks = append(checks, h.keyPermissions(keyPath))
	return status
}

func readLimited(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPEMBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPEMBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxPEMBytes)
	}
	return data, nil
}

func (h helper) keyPermissions(path string) Check {
	check := Check{Name: CheckKeyPerms}
	info, err := os.Stat(path)
	if err != nil {
		check.Detail = err.Error()
		return check
	}
	owner, ok := fileOwner(info)
	squidUID, uidOK := lookupUID(h.cfg.SquidUser)
	check.OK = info.Mode().Perm()&0o077 == 0 && ok && uidOK && owner == squidUID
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
	data, err := readLimitedConfig(path)
	if err != nil {
		return []string{"# " + err.Error()}
	}
	return portLines(string(data))
}

func readLimitedConfig(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, 1<<20))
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
		if strings.HasSuffix(line, "\\") {
			current.WriteString(strings.TrimSuffix(line, "\\") + " ")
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

func (h helper) pending() *Pending {
	csr, err := readLimited(h.pendingCSRPath())
	if err != nil {
		return nil
	}
	subject, kind, err := describeCSR(csr)
	if err != nil {
		return nil
	}
	pending := &Pending{Subject: subject, KeyType: kind, CSR: string(csr)}
	if info, err := os.Stat(h.pendingCSRPath()); err == nil {
		pending.CreatedAt = info.ModTime()
	}
	return pending
}

// createCSR writes a new pending key and CSR. An existing pending pair is
// replaced; the active certificate stays untouched.
func (h helper) createCSR(in io.Reader) error {
	var request CSRRequest
	decoder := json.NewDecoder(io.LimitReader(in, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	keyPEM, csrPEM, err := NewCSR(request)
	if err != nil {
		return err
	}
	if err := h.ensureDir(h.modeDir(config.TLSModeCSR)); err != nil {
		return err
	}
	if err := writeFile(h.pendingKeyPath(), keyPEM, 0o400, 0, -1); err != nil {
		return err
	}
	return writeFile(h.pendingCSRPath(), csrPEM, 0o444, 0, -1)
}

// ensureDir creates the certificate directory and the directory of a mode
// (root:<squid group> 0750) when they do not exist.
func (h helper) ensureDir(dir string) error {
	for _, path := range []string{h.cfg.Dir, dir} {
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := os.Mkdir(path, 0o750); err != nil {
			return err
		}
		gid, ok := lookupGID(h.cfg.SquidUser)
		if !ok {
			return fmt.Errorf("group of %s not found", h.cfg.SquidUser)
		}
		if err := chown(path, 0, gid); err != nil {
			return err
		}
	}
	return nil
}

// createCA creates a local root CA and installs it as the certificate of
// the local_ca mode. An existing CA of that mode is replaced.
func (h helper) createCA(ctx context.Context, in io.Reader) error {
	var request CARequest
	decoder := json.NewDecoder(io.LimitReader(in, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	certPEM, keyPEM, err := NewCA(request, h.now)
	if err != nil {
		return err
	}
	if err := h.ensureDir(h.modeDir(config.TLSModeLocalCA)); err != nil {
		return err
	}
	return h.installFiles(ctx, config.TLSModeLocalCA, certPEM, keyPEM)
}

// install puts the uploaded certificate and the pending key in place as the
// certificate of the csr mode.
func (h helper) install(ctx context.Context, in io.Reader) error {
	upload, err := io.ReadAll(io.LimitReader(in, maxPEMBytes+1))
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(h.pendingKeyPath())
	if err != nil {
		return errors.New("no pending key; create a CSR first")
	}
	certPEM, err := PrepareInstall(upload, keyPEM, h.now)
	if err != nil {
		return err
	}
	if err := h.installFiles(ctx, config.TLSModeCSR, certPEM, keyPEM); err != nil {
		return err
	}
	return errors.Join(os.Remove(h.pendingKeyPath()), os.Remove(h.pendingCSRPath()))
}

// installFiles writes certificate and key of a mode (owner Squid's user,
// mode 0400), checks the Squid configuration and restores the previous
// files when the check fails.
func (h helper) installFiles(ctx context.Context, mode string, certPEM, keyPEM []byte) error {
	uid, uidOK := lookupUID(h.cfg.SquidUser)
	gid, gidOK := lookupGID(h.cfg.SquidUser)
	if !uidOK || !gidOK {
		return fmt.Errorf("user %s not found", h.cfg.SquidUser)
	}
	certFile, keyFile := h.cfg.ModeFiles(mode)
	files := map[string][]byte{certFile: certPEM, keyFile: keyPEM}
	backups, err := backupFiles(files)
	if err != nil {
		return err
	}
	for path, data := range files {
		if err := writeFile(path, data, 0o400, uid, gid); err != nil {
			return errors.Join(err, restore(backups))
		}
	}
	if err := h.squidParse(ctx); err != nil {
		return errors.Join(fmt.Errorf("squid rejected the new certificate, the previous files were restored: %w", err), restore(backups))
	}
	return nil
}

// backupFiles copies existing files to <file>.bak and returns what to
// restore: the old content, or nil when there was no file.
func backupFiles(files map[string][]byte) (map[string][]byte, error) {
	backups := map[string][]byte{}
	for path := range files {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			backups[path] = nil
		case err != nil:
			return nil, err
		default:
			backups[path] = data
			info, statErr := os.Stat(path)
			if statErr != nil {
				return nil, statErr
			}
			uid, _ := fileOwner(info)
			gid, _ := fileGroup(info)
			if err := writeFile(path+".bak", data, 0o400, uid, gid); err != nil {
				return nil, err
			}
		}
	}
	return backups, nil
}

func restore(backups map[string][]byte) error {
	var errs []error
	for path, data := range backups {
		if data == nil {
			errs = append(errs, os.Remove(path))
			continue
		}
		info, err := os.Stat(path + ".bak")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		uid, _ := fileOwner(info)
		gid, _ := fileGroup(info)
		errs = append(errs, writeFile(path, data, 0o400, uid, gid))
	}
	return errors.Join(errs...)
}

// writeFile replaces path atomically with mode and owner; gid -1 keeps the
// directory's group.
func writeFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".sg-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	fail := func(err error) error { return errors.Join(err, os.Remove(name)) }
	if _, err := temp.Write(data); err != nil {
		return fail(errors.Join(err, temp.Close()))
	}
	if err := temp.Chmod(mode); err != nil {
		return fail(errors.Join(err, temp.Close()))
	}
	if err := temp.Sync(); err != nil {
		return fail(errors.Join(err, temp.Close()))
	}
	if err := temp.Close(); err != nil {
		return fail(err)
	}
	if err := chown(name, uid, gid); err != nil {
		return fail(err)
	}
	return os.Rename(name, path)
}

func (h helper) discard() error {
	err := errors.Join(os.Remove(h.pendingKeyPath()), os.Remove(h.pendingCSRPath()))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (h helper) squidArgs(action string) []string {
	var args []string
	if h.squid.MainConfig != "" {
		args = append(args, "-f", h.squid.MainConfig)
	}
	return append(args, "-k", action)
}

func (h helper) squidParse(ctx context.Context) error {
	return run(ctx, h.squid.Binary, h.squidArgs("parse")...)
}

// restart stops Squid and starts it again. On request it first empties the
// cache of generated host certificates (they may be signed by a previous
// CA) and creates it anew.
func (h helper) restart(ctx context.Context, in io.Reader) error {
	var request RestartRequest
	decoder := json.NewDecoder(io.LimitReader(in, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read request: %w", err)
	}
	if err := h.squidParse(ctx); err != nil {
		return err
	}
	db := filepath.Clean(h.cfg.CertDB)
	if request.ResetCertDB && strings.Count(db, "/") < 2 {
		return fmt.Errorf("refusing to empty %s", db)
	}
	if err := run(ctx, h.cfg.Rcctl, "stop", h.cfg.SquidService); err != nil {
		return err
	}
	var errs []error
	if request.ResetCertDB {
		errs = append(errs, h.resetCertDB(ctx, db))
	}
	errs = append(errs, run(ctx, h.cfg.Rcctl, "start", h.cfg.SquidService))
	return errors.Join(errs...)
}

// resetCertDB recreates Squid's certificate cache, owned by Squid's user.
func (h helper) resetCertDB(ctx context.Context, db string) error {
	if err := os.RemoveAll(db); err != nil {
		return err
	}
	if err := run(ctx, h.cfg.Certgen, "-c", "-s", db, "-M", h.cfg.CertDBSize); err != nil {
		return err
	}
	uid, uidOK := lookupUID(h.cfg.SquidUser)
	gid, gidOK := lookupGID(h.cfg.SquidUser)
	if !uidOK || !gidOK {
		return fmt.Errorf("user %s not found", h.cfg.SquidUser)
	}
	return chownTree(db, uid, gid)
}

func chownTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return chown(path, uid, gid)
	})
}

func run(ctx context.Context, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin"}
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Run(); err != nil {
		text := strings.TrimSpace(output.String())
		if len(text) > maxOutputBytes {
			text = text[:maxOutputBytes] + " ..."
		}
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(name), strings.Join(args, " "), err, text)
	}
	return nil
}
