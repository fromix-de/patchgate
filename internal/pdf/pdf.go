// Package pdf writes simple PDF documents: text in the standard fonts
// Helvetica, Helvetica-Bold and Courier, lines and filled shapes in RGB
// colours on A4 pages.
// It has no dependencies and embeds no fonts.
//
// Coordinates are points (1/72 inch) measured from the top left corner of
// the page; the writer converts them to the PDF coordinate system.
package pdf

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"
)

// A4 page size in points.
const (
	PageWidth  = 595.28
	PageHeight = 841.89
)

// Info is the document information shown by PDF viewers.
type Info struct {
	Title    string
	Author   string
	Producer string
	Created  time.Time
}

// Document is a PDF document under construction.
type Document struct {
	info    Info
	pages   []*bytes.Buffer
	current int
}

// New returns an empty document.
func New(info Info) *Document {
	return &Document{info: info, current: -1}
}

// AddPage appends a page and makes it the current page.
func (d *Document) AddPage() {
	d.pages = append(d.pages, &bytes.Buffer{})
	d.current = len(d.pages) - 1
}

// PageCount returns the number of pages.
func (d *Document) PageCount() int { return len(d.pages) }

// SetPage makes page index (counted from 0) the current page, for example to
// add page numbers once the total is known.
func (d *Document) SetPage(index int) {
	if index < 0 || index >= len(d.pages) {
		panic("pdf: page index out of range")
	}
	d.current = index
}

func (d *Document) content() *bytes.Buffer {
	if d.current < 0 {
		d.AddPage()
	}
	return d.pages[d.current]
}

// Color is an RGB colour with components from 0 to 1.
type Color struct{ R, G, B float64 }

// Hex returns the colour for a CSS notation such as "#2E3440". It panics on
// malformed input, since colours are constants of the caller.
func Hex(value string) Color {
	if len(value) != 7 || value[0] != '#' {
		panic("pdf: colour must be #RRGGBB: " + value)
	}
	component := func(i int) float64 {
		n, err := strconv.ParseUint(value[i:i+2], 16, 8)
		if err != nil {
			panic("pdf: colour must be #RRGGBB: " + value)
		}
		return float64(n) / 255
	}
	return Color{component(1), component(3), component(5)}
}

func (c Color) operands() string {
	return number3(c.R) + " " + number3(c.G) + " " + number3(c.B)
}

// Text draws text with its baseline at y.
func (d *Document) Text(x, y float64, font Font, size float64, color Color, text string) {
	d.SpacedText(x, y, font, size, 0, color, text)
}

// SpacedText draws text with additional space between the characters.
func (d *Document) SpacedText(x, y float64, font Font, size, spacing float64, color Color, text string) {
	fmt.Fprintf(d.content(), "BT %s rg /F%d %s Tf %s Tc %s %s Td (%s) Tj ET\n",
		color.operands(), font+1, number(size), number(spacing), number(x), number(PageHeight-y), escape(encode(text)))
}

// Line draws a line of the given width.
func (d *Document) Line(x1, y1, x2, y2, width float64, color Color) {
	fmt.Fprintf(d.content(), "%s RG %s w %s %s m %s %s l S\n",
		color.operands(), number(width), number(x1), number(PageHeight-y1), number(x2), number(PageHeight-y2))
}

// FillRect fills a rectangle whose top left corner is at x, y.
func (d *Document) FillRect(x, y, width, height float64, color Color) {
	fmt.Fprintf(d.content(), "%s rg %s %s %s %s re f\n",
		color.operands(), number(x), number(PageHeight-y-height), number(width), number(height))
}

// RoundRect draws a rectangle with rounded corners whose top left corner is
// at x, y: filled with fill and outlined with stroke unless stroke is nil.
func (d *Document) RoundRect(x, y, width, height, radius float64, fill Color, stroke *Color) {
	// Distance of the Bezier control points for a quarter circle.
	k := radius * 0.5523
	left, right := x, x+width
	top, bottom := PageHeight-y, PageHeight-y-height
	out := d.content()
	fmt.Fprintf(out, "%s rg ", fill.operands())
	operator := "f"
	if stroke != nil {
		fmt.Fprintf(out, "%s RG 0.6 w ", stroke.operands())
		operator = "B"
	}
	point := func(x, y float64) string { return number(x) + " " + number(y) }
	fmt.Fprintf(out, "%s m %s l %s %s %s c ", point(left+radius, bottom), point(right-radius, bottom),
		point(right-radius+k, bottom), point(right, bottom+radius-k), point(right, bottom+radius))
	fmt.Fprintf(out, "%s l %s %s %s c ", point(right, top-radius),
		point(right, top-radius+k), point(right-radius+k, top), point(right-radius, top))
	fmt.Fprintf(out, "%s l %s %s %s c ", point(left+radius, top),
		point(left+radius-k, top), point(left, top-radius+k), point(left, top-radius))
	fmt.Fprintf(out, "%s l %s %s %s c h %s\n", point(left, bottom+radius),
		point(left, bottom+radius-k), point(left+radius-k, bottom), point(left+radius, bottom), operator)
}

// WriteTo writes the complete document.
func (d *Document) WriteTo(w io.Writer) (int64, error) {
	if len(d.pages) == 0 {
		d.AddPage()
	}
	out := &writer{}
	out.raw("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	// Objects: 1 catalog, 2 page tree, 3 to 5 fonts, 6 info, then one
	// page and one content stream per page.
	const firstPage = 7
	kids := &bytes.Buffer{}
	for i := range d.pages {
		fmt.Fprintf(kids, "%d 0 R ", firstPage+2*i)
	}
	out.object(1, "<< /Type /Catalog /Pages 2 0 R >>")
	out.object(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", bytes.TrimSpace(kids.Bytes()), len(d.pages)))
	for _, font := range []Font{Regular, Bold, Mono} {
		out.object(3+int(font), fmt.Sprintf("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>",
			font.baseName()))
	}
	out.object(6, d.infoDictionary())
	for i, page := range d.pages {
		pageID := firstPage + 2*i
		out.object(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] "+
			"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>",
			number(PageWidth), number(PageHeight), pageID+1))
		out.stream(pageID+1, page.Bytes())
	}
	out.trailer(6)
	return out.buffer.WriteTo(w)
}

func (d *Document) infoDictionary() string {
	var info bytes.Buffer
	info.WriteString("<< ")
	for _, field := range []struct{ key, value string }{
		{"Title", d.info.Title}, {"Author", d.info.Author}, {"Producer", d.info.Producer},
	} {
		if field.value != "" {
			fmt.Fprintf(&info, "/%s (%s) ", field.key, escape(encode(field.value)))
		}
	}
	if !d.info.Created.IsZero() {
		fmt.Fprintf(&info, "/CreationDate (%s) ", pdfDate(d.info.Created))
	}
	info.WriteString(">>")
	return info.String()
}

// pdfDate formats a time as PDF date string, for example D:20261209143000Z.
func pdfDate(t time.Time) string {
	return "D:" + t.UTC().Format("20060102150405") + "Z"
}

// writer assembles objects and the cross-reference table.
type writer struct {
	buffer  bytes.Buffer
	offsets []int // offset of object n at index n-1
}

func (w *writer) raw(text string) { w.buffer.WriteString(text) }

func (w *writer) begin(id int) {
	for len(w.offsets) < id {
		w.offsets = append(w.offsets, 0)
	}
	w.offsets[id-1] = w.buffer.Len()
	fmt.Fprintf(&w.buffer, "%d 0 obj\n", id)
}

func (w *writer) object(id int, body string) {
	w.begin(id)
	w.buffer.WriteString(body)
	w.buffer.WriteString("\nendobj\n")
}

func (w *writer) stream(id int, data []byte) {
	w.begin(id)
	fmt.Fprintf(&w.buffer, "<< /Length %d >>\nstream\n", len(data))
	w.buffer.Write(data)
	w.buffer.WriteString("\nendstream\nendobj\n")
}

func (w *writer) trailer(infoID int) {
	start := w.buffer.Len()
	fmt.Fprintf(&w.buffer, "xref\n0 %d\n0000000000 65535 f \n", len(w.offsets)+1)
	for _, offset := range w.offsets {
		fmt.Fprintf(&w.buffer, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&w.buffer, "trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(w.offsets)+1, infoID, start)
}

// escape makes encoded text safe inside a PDF string literal.
func escape(encoded []byte) []byte {
	escaped := make([]byte, 0, len(encoded))
	for _, b := range encoded {
		if b == '(' || b == ')' || b == '\\' {
			escaped = append(escaped, '\\')
		}
		escaped = append(escaped, b)
	}
	return escaped
}

// number3 formats a colour component with at most three decimals.
func number3(value float64) string {
	return strconv.FormatFloat(math.Round(value*1000)/1000, 'f', -1, 64)
}

// number formats a coordinate with at most two decimals.
func number(value float64) string {
	return strconv.FormatFloat(math.Round(value*100)/100, 'f', -1, 64)
}
