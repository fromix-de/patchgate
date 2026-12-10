package logtail

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// startTailer runs a tailer until the test ends and returns its lines.
func startTailer(t *testing.T, path string, start Position, startAtEnd bool) <-chan Line {
	t.Helper()
	tailer := &Tailer{Path: path, PollInterval: 10 * time.Millisecond, MaxLineBytes: 64,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan Line, 10)
	done := make(chan error, 1)
	go func() { done <- tailer.Run(ctx, start, startAtEnd, lines) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("tailer stopped with %v", err)
		}
	})
	return lines
}

func appendText(t *testing.T, path, text string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, lines <-chan Line) Line {
	t.Helper()
	select {
	case line := <-lines:
		return line
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for line")
		return Line{}
	}
}

func TestTailFollowsAndHandlesPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendText(t, path, "old line\n")
	lines := startTailer(t, path, Position{}, true)

	time.Sleep(50 * time.Millisecond)
	appendText(t, path, "first ")
	time.Sleep(30 * time.Millisecond)
	appendText(t, path, "line\n"+string(make([]byte, 100))+"\nsecond line\n")

	if line := receive(t, lines); line.Text != "first line" {
		t.Fatalf("got %q", line.Text)
	}
	line := receive(t, lines)
	if line.Text != "second line" {
		t.Fatalf("over-long line not skipped, got %q", line.Text)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if line.Position.Offset != info.Size() {
		t.Fatalf("offset = %d, size = %d", line.Position.Offset, info.Size())
	}
}

func TestTailResumesFromPosition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendText(t, path, "a\nb\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := startTailer(t, path, Position{FileID: fileID(info), Offset: 2}, false)
	if line := receive(t, lines); line.Text != "b" {
		t.Fatalf("got %q", line.Text)
	}
}

func TestTailRestartsPositionOfAnotherFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendText(t, path, "a\nb\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileID(info) == 0 {
		t.Skip("file IDs are not available here")
	}
	lines := startTailer(t, path, Position{FileID: fileID(info) + 1, Offset: 2}, false)
	if line := receive(t, lines); line.Text != "a" {
		t.Fatalf("position of a rotated file was applied, got %q", line.Text)
	}
}

func TestTailFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	appendText(t, path, "before\n")
	lines := startTailer(t, path, Position{}, false)
	if line := receive(t, lines); line.Text != "before" {
		t.Fatalf("got %q", line.Text)
	}
	if err := os.Rename(path, filepath.Join(dir, "access.log.0")); err != nil {
		t.Skipf("renaming an open file is not supported here: %v", err)
	}
	appendText(t, path, "after\n")
	if line := receive(t, lines); line.Text != "after" {
		t.Fatalf("got %q", line.Text)
	}
}

func TestTailDetectsTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendText(t, path, "one\n")
	lines := startTailer(t, path, Position{}, false)
	if line := receive(t, lines); line.Text != "one" {
		t.Fatalf("got %q", line.Text)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	appendText(t, path, "two\n")
	if line := receive(t, lines); line.Text != "two" {
		t.Fatalf("got %q", line.Text)
	}
}
