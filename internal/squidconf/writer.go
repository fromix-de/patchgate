package squidconf

import (
	"context"
	"errors"
	"regexp"

	"github.com/fromix-de/libgate/activate"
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

// managedFilePattern matches the value files and error pages owned by patchGate. Other files
// in the whitelist directory are never touched.
var managedFilePattern = regexp.MustCompile(`^((preset|client|group)_[0-9]+(_(domains|urls|members|bump_[0-9]+|tlsbump(_[0-9]+)?|port_[0-9]+_(http|https|ftp|tunnel)))?|tls_(bump_src|nobump|never_src)|sg_direct_(domains|networks))\.txt$|^ERR_[A-Z_]+$`)

// Writer installs generated files.
type Writer struct {
	files      *activate.Writer
	controller Controller
}

// NewWriter returns a Writer for layout that validates with controller.
func NewWriter(layout Layout, controller Controller) *Writer {
	target := activate.Target{Files: []string{layout.ConfFile}, Dir: layout.WhitelistDir, Pattern: managedFilePattern,
		Rejected: ErrParse, NotActivated: ErrReconfigure,
		// The configuration may hold the password of the parent proxy:
		// readable for root, patchGate and Squid's group only.
		Mode: 0o640}
	return &Writer{files: activate.NewWriter(target, controller.Parse), controller: controller}
}

// Apply installs files. It returns false without running any command when
// the files on disk already match. When Squid rejects the new files the
// previous state is restored and an error wrapping ErrParse is returned.
func (w *Writer) Apply(ctx context.Context, files Files) (bool, error) {
	return w.files.Apply(ctx, files, w.controller.Reconfigure)
}

// ApplyWith works like Apply but activates accepted files with activate
// instead of a reconfigure, for changes Squid only applies on a restart.
func (w *Writer) ApplyWith(ctx context.Context, files Files, activate func(context.Context) error) (bool, error) {
	return w.files.Apply(ctx, files, activate)
}
