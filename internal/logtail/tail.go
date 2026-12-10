// Package logtail follows a growing log file and survives rotation and
// truncation.
package logtail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"
)

// Position identifies a byte offset within one specific file.
type Position struct {
	FileID uint64
	Offset int64
}

// Line is a complete log line together with the position right after it.
type Line struct {
	Text     string
	Position Position
}

// Tailer follows one file.
type Tailer struct {
	Path         string
	PollInterval time.Duration
	MaxLineBytes int
	Logger       *slog.Logger
}

// follower holds the state of one open file.
type follower struct {
	file    *os.File
	info    fs.FileInfo
	reader  *bufio.Reader
	fileID  uint64
	offset  int64
	partial []byte
	skip    bool // discarding an over-long line until its end
}

// Run emits complete lines to out until ctx is cancelled. Reading resumes at
// start when start refers to the current file; otherwise it starts at the
// beginning, or at the end when startAtEnd is set and no position is known.
func (t *Tailer) Run(ctx context.Context, start Position, startAtEnd bool, out chan<- Line) error {
	var current *follower
	defer func() {
		if current != nil {
			t.closeFollower(current)
		}
	}()
	first := true
	ticker := time.NewTicker(t.PollInterval)
	defer ticker.Stop()
	for {
		if current == nil {
			opened, err := t.open(start, first, startAtEnd)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Logger.Warn("opening access log failed", "path", t.Path, "error", err)
			}
			if opened != nil {
				current, first = opened, false
			}
		}
		if current != nil {
			replaced, err := t.drain(ctx, current, out)
			if err != nil {
				return err
			}
			if replaced {
				t.closeFollower(current)
				current = nil
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (t *Tailer) open(start Position, first, startAtEnd bool) (*follower, error) {
	file, err := os.Open(t.Path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	current := &follower{file: file, info: info, fileID: fileID(info)}
	switch {
	case first && start.Offset > 0 && start.FileID == current.fileID && start.Offset <= info.Size():
		current.offset = start.Offset
	case first && start.Offset == 0 && startAtEnd:
		current.offset = info.Size()
	}
	if _, err := file.Seek(current.offset, io.SeekStart); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	current.reader = bufio.NewReader(file)
	return current, nil
}

// drain reads all complete lines that are available. It reports whether the
// path now refers to a different file (rotation) or the file was truncated.
func (t *Tailer) drain(ctx context.Context, current *follower, out chan<- Line) (bool, error) {
	for {
		chunk, err := current.reader.ReadSlice('\n')
		current.offset += int64(len(chunk))
		if emitErr := t.consume(ctx, current, chunk, err == nil, out); emitErr != nil {
			return false, emitErr
		}
		switch {
		case err == nil, errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return t.replaced(current)
		default:
			return false, fmt.Errorf("read access log: %w", err)
		}
	}
}

// consume appends chunk to the current line and emits it once complete.
func (t *Tailer) consume(ctx context.Context, current *follower, chunk []byte, complete bool, out chan<- Line) error {
	if !current.skip {
		current.partial = append(current.partial, chunk...)
		if len(current.partial) > t.MaxLineBytes {
			t.Logger.Warn("discarding over-long access log line", "limit", t.MaxLineBytes)
			current.partial, current.skip = nil, true
		}
	}
	if !complete {
		return nil
	}
	text := string(trimNewline(current.partial))
	skipped := current.skip
	current.partial, current.skip = current.partial[:0], false
	if skipped || text == "" {
		return nil
	}
	select {
	case out <- Line{Text: text, Position: Position{FileID: current.fileID, Offset: current.offset}}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// replaced reports whether the path was rotated away or the file truncated.
func (t *Tailer) replaced(current *follower) (bool, error) {
	pathInfo, err := os.Stat(t.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat access log: %w", err)
	}
	if !os.SameFile(current.info, pathInfo) {
		t.Logger.Info("access log rotated", "path", t.Path)
		return true, nil
	}
	if pathInfo.Size() < current.offset {
		t.Logger.Info("access log truncated", "path", t.Path)
		return true, nil
	}
	return false, nil
}

func (t *Tailer) closeFollower(current *follower) {
	if err := current.file.Close(); err != nil {
		t.Logger.Warn("closing access log failed", "error", err)
	}
}

func trimNewline(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}
