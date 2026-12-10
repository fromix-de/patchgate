package pdf

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func render(t *testing.T, doc *Document) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := doc.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestWriteToProducesValidCrossReference checks the file structure: every
// offset in the cross-reference table points to its object, and startxref
// points to the table.
func TestWriteToProducesValidCrossReference(t *testing.T) {
	doc := New(Info{Title: "Bericht (Test)", Producer: "patchGate", Created: time.Date(2026, 12, 9, 14, 30, 0, 0, time.UTC)})
	doc.Text(50, 50, Regular, 10, Hex("#2E3440"), "Seite eins")
	doc.AddPage()
	doc.Text(50, 50, Mono, 10, Color{}, "Seite zwei")
	data := render(t, doc)

	if !bytes.HasPrefix(data, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(data, []byte("%%EOF\n")) {
		t.Fatal("header or trailer missing")
	}
	start, err := strconv.Atoi(regexp.MustCompile(`startxref\n(\d+)`).FindStringSubmatch(string(data))[1])
	if err != nil || !bytes.HasPrefix(data[start:], []byte("xref\n")) {
		t.Fatalf("startxref does not point to the table: %v", err)
	}
	entries := regexp.MustCompile(`(\d{10}) 00000 n `).FindAllStringSubmatch(string(data[start:]), -1)
	if len(entries) != 10 {
		t.Fatalf("objects = %d, want 10 (6 shared, 2 per page)", len(entries))
	}
	for i, entry := range entries {
		offset, _ := strconv.Atoi(entry[1])
		if want := fmt.Sprintf("%d 0 obj\n", i+1); !bytes.HasPrefix(data[offset:], []byte(want)) {
			t.Errorf("object %d: offset %d points to %q", i+1, offset, data[offset:offset+10])
		}
	}
	for _, want := range []string{"/Count 2", "/Title (Bericht \\(Test\\))", "/CreationDate (D:20261209143000Z)", "/BaseFont /Courier", "0.18 0.204 0.251 rg"} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("missing %q", want)
		}
	}
}

// TestEncodeUsesWinAnsi checks umlauts, typographic quotes and characters
// outside the encoding.
func TestEncodeUsesWinAnsi(t *testing.T) {
	got := encode("Größe „x“ – 5 € ✓\t")
	want := []byte{'G', 'r', 0xF6, 0xDF, 'e', ' ', 0x84, 'x', 0x93, ' ', 0x96, ' ', '5', ' ', 0x80, ' ', '?', ' '}
	if !bytes.Equal(got, want) {
		t.Errorf("encode = % x, want % x", got, want)
	}
}

func TestHexParsesColours(t *testing.T) {
	if got := Hex("#36718E"); got != (Color{0x36 / 255.0, 0x71 / 255.0, 0x8E / 255.0}) {
		t.Errorf("Hex = %+v", got)
	}
}

func TestTextWidthUsesFontMetrics(t *testing.T) {
	if got := TextWidth(Mono, 10, "abc"); got != 18 {
		t.Errorf("width of Courier abc = %v, want 18", got)
	}
	if got := TextWidth(Regular, 10, "Hi"); got != (722+222)*10/1000.0 {
		t.Errorf("width of Hi = %v", got)
	}
	if TextWidth(Bold, 10, "b") <= TextWidth(Regular, 10, "b") {
		t.Error("bold b is not wider than regular b")
	}
}

// TestWrapBreaksLongWords checks that a URL without spaces is broken after a
// slash or dot and that no line exceeds the width.
func TestWrapBreaksLongWords(t *testing.T) {
	text := "Ziel https://downloads.example.org/pub/releases/2026/very-long-file-name.tar.gz erreichbar"
	width := 120.0
	lines := Wrap(Regular, 9, text, width)
	if len(lines) < 3 {
		t.Fatalf("lines = %q, want the URL broken", lines)
	}
	for _, line := range lines {
		if TextWidth(Regular, 9, line) > width {
			t.Errorf("line %q is wider than %v", line, width)
		}
	}
	if strings.Join(lines, "") != strings.ReplaceAll(text, " ", "") {
		t.Errorf("characters lost: %q", lines)
	}
	if !strings.HasSuffix(lines[1], "/") && !strings.HasSuffix(lines[1], ".") && !strings.HasSuffix(lines[1], "-") {
		t.Errorf("line %q does not end at a break character", lines[1])
	}
}

// TestTableRepeatsHeaderOnNewPage checks that a long table continues on a
// new page with its header.
func TestTableRepeatsHeaderOnNewPage(t *testing.T) {
	doc := New(Info{})
	flow := NewFlow(doc, Theme{}, 40, 40)
	table := Table{Columns: []Column{{Title: "Kopfzeile", Width: 0.5}, {Title: "Wert", Width: 0.5}}, Size: 9}
	for i := 0; i < 120; i++ {
		table.Rows = append(table.Rows, []Cell{{Text: "Zeile " + strconv.Itoa(i)}, {Text: "x", Badge: &Badge{}}})
	}
	flow.Table(table)
	if doc.PageCount() < 2 {
		t.Fatalf("pages = %d, want at least 2", doc.PageCount())
	}
	for i, page := range doc.pages {
		if !bytes.Contains(page.Bytes(), []byte("(KOPFZEILE)")) {
			t.Errorf("page %d has no header", i+1)
		}
	}
}

// TestHeadingMovesToNextPage checks that a heading is not left alone at the
// bottom of a page.
func TestHeadingMovesToNextPage(t *testing.T) {
	doc := New(Info{})
	flow := NewFlow(doc, Theme{}, 40, 40)
	flow.Space(PageHeight - 40 - 40 - 50)
	flow.Heading("Abschnitt", 12, Color{}, 60)
	if doc.PageCount() != 2 || !bytes.Contains(doc.pages[1].Bytes(), []byte("(Abschnitt)")) {
		t.Errorf("heading not moved to page 2")
	}
}
