// Package backup writes backups of the database and the settings: on
// request as a download and every night into a directory, where the
// oldest ones are deleted.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

// Sources are the files of a backup.
type Sources struct {
	Snapshot string // consistent copy of the database, see Snapshot
	Database string // path of the database itself, for the manifest
	Config   string // config.yaml
	Settings string // settings.yaml
}

// namePattern matches the file names written by FileName.
var namePattern = regexp.MustCompile(`^patchgate-backup-\d{8}-\d{6}\.tar\.gz$`)

// FileName is the name of a backup created at t.
func FileName(t time.Time) string {
	return "patchgate-backup-" + t.Format("20060102-150405") + ".tar.gz"
}

// ValidName reports whether name is a backup file name.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// Snapshot writes a consistent copy of the database next to it and
// returns its path. The caller removes the copy after use.
func Snapshot(ctx context.Context, db *store.Store, now time.Time) (string, error) {
	path := filepath.Join(filepath.Dir(db.Path()), fmt.Sprintf(".backup-%d.db", now.UnixNano()))
	if err := db.Snapshot(ctx, path); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// Write writes a tar.gz with the database copy, config.yaml, settings.yaml
// and a manifest to w.
func Write(w io.Writer, sources Sources, now time.Time) error {
	zipper := gzip.NewWriter(w)
	archive := tar.NewWriter(zipper)
	manifest := fmt.Sprintf("patchGate backup\ncreated: %s\nconfig: %s\nsettings: %s\ndatabase: %s\n",
		now.UTC().Format(time.RFC3339), sources.Config, sources.Settings, sources.Database)
	if err := writeFile(archive, "MANIFEST.txt", []byte(manifest), now); err != nil {
		return err
	}
	files := []struct{ name, path string }{
		{"patchgate.db", sources.Snapshot},
		{"config.yaml", sources.Config},
		{"settings.yaml", sources.Settings},
	}
	for _, file := range files {
		data, err := os.ReadFile(file.path)
		if err != nil {
			return fmt.Errorf("read %s: %w", file.path, err)
		}
		if err := writeFile(archive, file.name, data, now); err != nil {
			return err
		}
	}
	if err := archive.Close(); err != nil {
		return err
	}
	return zipper.Close()
}

func writeFile(archive *tar.Writer, name string, data []byte, now time.Time) error {
	header := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: now, Typeflag: tar.TypeReg}
	if err := archive.WriteHeader(header); err != nil {
		return err
	}
	_, err := archive.Write(data)
	return err
}
