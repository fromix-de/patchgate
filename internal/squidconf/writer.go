package squidconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
)

// ErrParse is returned when Squid rejects the generated configuration. The
// previous files have been restored in that case.
var ErrParse = errors.New("squid rejected the configuration")

// ErrReconfigure is returned when the configuration was installed but Squid
// could not be told to reload it (reconfigure or restart).
var ErrReconfigure = errors.New("squid could not be reloaded or restarted")

// Controller runs Squid's maintenance commands.
type Controller interface {
	Parse(ctx context.Context) error
	Reconfigure(ctx context.Context) error
}

// managedFilePattern matches the value files owned by patchGate. Other files
// in the whitelist directory are never touched.
var managedFilePattern = regexp.MustCompile(`^((preset|client|group)_[0-9]+(_(domains|urls|members|bump_[0-9]+|tlsbump(_[0-9]+)?|port_[0-9]+_(http|https|ftp|tunnel)))?|tls_(bump_src|nobump|never_src))\.txt$`)

const fileMode fs.FileMode = 0o644

// Writer installs generated files.
type Writer struct {
	layout     Layout
	controller Controller
}

// NewWriter returns a Writer for layout that validates with controller.
func NewWriter(layout Layout, controller Controller) *Writer {
	return &Writer{layout: layout, controller: controller}
}

// Apply installs files. It returns false without running any command when
// the files on disk already match. When Squid rejects the new files the
// previous state is restored and an error wrapping ErrParse is returned.
func (w *Writer) Apply(ctx context.Context, files Files) (bool, error) {
	return w.ApplyWith(ctx, files, w.controller.Reconfigure)
}

// ApplyWith works like Apply but activates accepted files with activate
// instead of a reconfigure, for changes Squid only applies on a restart.
func (w *Writer) ApplyWith(ctx context.Context, files Files, activate func(context.Context) error) (bool, error) {
	if err := w.checkPaths(files); err != nil {
		return false, err
	}
	previous, err := w.readManaged()
	if err != nil {
		return false, err
	}
	if sameFiles(previous, files) {
		return false, nil
	}
	if err := w.install(files, previous); err != nil {
		return false, errors.Join(err, w.restore(previous, files))
	}
	if err := w.controller.Parse(ctx); err != nil {
		if restoreErr := w.restore(previous, files); restoreErr != nil {
			return false, errors.Join(fmt.Errorf("%w: %w", ErrParse, err), restoreErr)
		}
		return false, fmt.Errorf("%w: %w", ErrParse, err)
	}
	if err := activate(ctx); err != nil {
		return true, fmt.Errorf("%w: %w", ErrReconfigure, err)
	}
	return true, nil
}

// checkPaths makes sure only the include file and managed files in the
// whitelist directory are written.
func (w *Writer) checkPaths(files Files) error {
	for name := range files {
		if name == w.layout.ConfFile {
			continue
		}
		if path.Dir(name) != w.layout.WhitelistDir || !managedFilePattern.MatchString(path.Base(name)) {
			return fmt.Errorf("%w: refusing to write %q", ErrUnsafeValue, name)
		}
	}
	return nil
}

// readManaged returns the current contents of all managed files.
func (w *Writer) readManaged() (Files, error) {
	current := Files{}
	entries, err := os.ReadDir(w.layout.WhitelistDir)
	if err != nil {
		return nil, fmt.Errorf("read whitelist directory: %w", err)
	}
	names := []string{w.layout.ConfFile}
	for _, entry := range entries {
		if entry.Type().IsRegular() && managedFilePattern.MatchString(entry.Name()) {
			names = append(names, path.Join(w.layout.WhitelistDir, entry.Name()))
		}
	}
	for _, name := range names {
		content, err := os.ReadFile(filepath.FromSlash(name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		current[name] = content
	}
	return current, nil
}

// install writes target and removes managed files that are not part of it.
func (w *Writer) install(target, current Files) error {
	for name, content := range target {
		if err := writeAtomic(name, content); err != nil {
			return err
		}
	}
	for name := range current {
		if _, keep := target[name]; !keep {
			if err := os.Remove(filepath.FromSlash(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("remove %s: %w", name, err)
			}
		}
	}
	return w.syncDirectories()
}

// restore puts previous back after a failed install of attempted.
func (w *Writer) restore(previous, attempted Files) error {
	if err := w.install(previous, attempted); err != nil {
		return fmt.Errorf("restore previous configuration: %w", err)
	}
	return nil
}

func (w *Writer) syncDirectories() error {
	for _, dir := range []string{path.Dir(w.layout.ConfFile), w.layout.WhitelistDir} {
		if err := syncDir(filepath.FromSlash(dir)); err != nil {
			return fmt.Errorf("sync %s: %w", dir, err)
		}
	}
	return nil
}

// writeAtomic writes content to a temporary file in the same directory,
// flushes it to disk and renames it over name.
func writeAtomic(name string, content []byte) error {
	target := filepath.FromSlash(name)
	temporary := filepath.Join(filepath.Dir(target), "."+filepath.Base(target)+".tmp")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fileMode)
	if err != nil {
		return fmt.Errorf("create %s: %w", temporary, err)
	}
	if err := writeAndSync(file, content); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", temporary, err), os.Remove(temporary))
	}
	if err := os.Rename(temporary, target); err != nil {
		return errors.Join(fmt.Errorf("rename %s: %w", temporary, err), os.Remove(temporary))
	}
	return nil
}

func writeAndSync(file *os.File, content []byte) error {
	_, writeErr := file.Write(content)
	var chmodErr, syncErr error
	if writeErr == nil {
		chmodErr = file.Chmod(fileMode)
	}
	if writeErr == nil && chmodErr == nil {
		syncErr = file.Sync()
	}
	return errors.Join(writeErr, chmodErr, syncErr, file.Close())
}

func sameFiles(a, b Files) bool {
	if len(a) != len(b) {
		return false
	}
	for name, content := range a {
		other, ok := b[name]
		if !ok || !bytes.Equal(content, other) {
			return false
		}
	}
	return true
}
