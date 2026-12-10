package pdf

import (
	"strings"
	"unicode/utf8"
)

// Theme holds the colours of the layout elements.
type Theme struct {
	Text       Color // body text
	Muted      Color // labels, secondary text, table headings
	Line       Color // lines between table rows
	LineStrong Color // line below table headings
	TableHead  Color // background of table headings
}

// Flow places content from top to bottom and starts a new page when the
// current one is full.
type Flow struct {
	doc    *Document
	theme  Theme
	margin float64
	bottom float64 // space kept free at the bottom for the footer
	y      float64
}

// NewFlow starts a flow on a new page of doc. bottom is the space below the
// content that stays free, for example for page numbers.
func NewFlow(doc *Document, theme Theme, margin, bottom float64) *Flow {
	flow := &Flow{doc: doc, theme: theme, margin: margin, bottom: bottom}
	flow.NewPage()
	return flow
}

// Doc returns the document, for drawing inside a block from Reserve.
func (f *Flow) Doc() *Document { return f.doc }

// NewPage continues on a new page.
func (f *Flow) NewPage() {
	f.doc.AddPage()
	f.y = f.margin
}

// Left is the left edge of the content.
func (f *Flow) Left() float64 { return f.margin }

// Width is the width available for content.
func (f *Flow) Width() float64 { return PageWidth - 2*f.margin }

func (f *Flow) limit() float64 { return PageHeight - f.bottom }

// ensure starts a new page unless height fits on the current one.
func (f *Flow) ensure(height float64) {
	if f.y+height > f.limit() && f.y > f.margin {
		f.NewPage()
	}
}

// Reserve returns the top of a block of the given height, on a new page if
// it does not fit, and moves below it. keep is space that must follow on
// the same page.
func (f *Flow) Reserve(height, keep float64) float64 {
	f.ensure(height + keep)
	top := f.y
	f.y += height
	return top
}

// Space adds vertical space.
func (f *Flow) Space(height float64) { f.y += height }

// Heading writes a bold heading. keep is the space that must follow on the
// same page, so that a heading never stands alone at the bottom of a page.
func (f *Flow) Heading(text string, size float64, color Color, keep float64) {
	f.ensure(size*1.6 + keep)
	f.y += size
	f.doc.Text(f.margin, f.y, Bold, size, color, text)
	f.y += size * 0.6
}

// Paragraph writes wrapped text.
func (f *Flow) Paragraph(text string, font Font, size float64, color Color) {
	leading := size * 1.4
	for _, line := range Wrap(font, size, text, f.Width()) {
		f.ensure(leading)
		f.y += leading
		f.doc.Text(f.margin, f.y-size*0.3, font, size, color, line)
	}
}

// Column is a table column; Width is its share of the table width.
type Column struct {
	Title string
	Width float64
}

// Badge draws a cell as an outlined label, like the badges of the web
// interface.
type Badge struct {
	Stroke Color
	Fill   Color
}

// Cell is the content of a table cell. A zero Color means the theme's text
// colour.
type Cell struct {
	Text  string
	Font  Font
	Color Color
	Badge *Badge
}

// Table describes a table whose header is repeated on every page.
type Table struct {
	Columns []Column
	Rows    [][]Cell
	Size    float64 // font size
}

// Table padding in points.
const (
	cellPadX = 6
	cellPadY = 5
)

// Table writes a table. Cells wrap; rows are not split across pages.
func (f *Flow) Table(table Table) {
	widths := make([]float64, len(table.Columns))
	for i, column := range table.Columns {
		widths[i] = column.Width * f.Width()
	}
	headerSize := table.Size - 1.2
	headerHeight := headerSize + 2*cellPadY + 2
	first := f.layoutRow(firstOr(table.Rows), widths, table.Size)
	f.ensure(headerHeight + first.height)
	f.drawHeader(table.Columns, widths, headerSize, headerHeight)
	for _, cells := range table.Rows {
		row := f.layoutRow(cells, widths, table.Size)
		if f.y+row.height > f.limit() && f.y > f.margin {
			f.NewPage()
			f.drawHeader(table.Columns, widths, headerSize, headerHeight)
		}
		f.drawRow(row, widths, table.Size)
	}
}

func firstOr(rows [][]Cell) []Cell {
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func (f *Flow) drawHeader(columns []Column, widths []float64, size, height float64) {
	f.doc.FillRect(f.margin, f.y, f.Width(), height, f.theme.TableHead)
	x := f.margin
	for i, column := range columns {
		f.doc.SpacedText(x+cellPadX, f.y+cellPadY+size+0.5, Bold, size, size*0.06, f.theme.Muted, strings.ToUpper(column.Title))
		x += widths[i]
	}
	f.y += height
	f.doc.Line(f.margin, f.y, f.margin+f.Width(), f.y, 0.7, f.theme.LineStrong)
}

type rowLayout struct {
	cells  []Cell
	lines  [][]string
	height float64
}

func (f *Flow) layoutRow(cells []Cell, widths []float64, size float64) rowLayout {
	row := rowLayout{cells: make([]Cell, len(widths)), lines: make([][]string, len(widths))}
	most := 1
	for i := range widths {
		if i < len(cells) {
			row.cells[i] = cells[i]
		}
		cell := row.cells[i]
		if cell.Badge != nil {
			row.lines[i] = []string{cell.Text}
		} else {
			row.lines[i] = Wrap(cell.Font, size, cell.Text, widths[i]-2*cellPadX)
		}
		most = max(most, len(row.lines[i]))
	}
	row.height = float64(most)*leadingFor(size) + 2*cellPadY
	return row
}

func leadingFor(size float64) float64 { return size * 1.35 }

func (f *Flow) drawRow(row rowLayout, widths []float64, size float64) {
	leading := leadingFor(size)
	x := f.margin
	for i, cell := range row.cells {
		color := cell.Color
		if color == (Color{}) {
			color = f.theme.Text
		}
		if cell.Badge != nil && cell.Text != "" {
			f.drawBadge(x+cellPadX, f.y+cellPadY-1.5, size, cell)
		} else {
			for n, line := range row.lines[i] {
				f.doc.Text(x+cellPadX, f.y+cellPadY+float64(n)*leading+size*0.85, cell.Font, size, color, line)
			}
		}
		x += widths[i]
	}
	f.y += row.height
	f.doc.Line(f.margin, f.y, f.margin+f.Width(), f.y, 0.5, f.theme.Line)
}

// drawBadge draws an outlined label with its top at y.
func (f *Flow) drawBadge(x, y, size float64, cell Cell) {
	badgeSize := size - 1
	width := TextWidth(cell.Font, badgeSize, cell.Text) + 7
	height := badgeSize + 5
	stroke := cell.Badge.Stroke
	f.doc.RoundRect(x, y, width, height, 2, cell.Badge.Fill, &stroke)
	f.doc.Text(x+3.5, y+height-3.2, cell.Font, badgeSize, cell.Badge.Stroke, cell.Text)
}

// Pairs writes a list of labels and values, one pair per row, with the
// labels in the muted colour.
func (f *Flow) Pairs(pairs [][2]string, labelWidth, size float64) {
	leading := leadingFor(size)
	valueWidth := f.Width() - labelWidth
	for _, pair := range pairs {
		labels := Wrap(Regular, size, pair[0], labelWidth-cellPadX)
		values := Wrap(Regular, size, pair[1], valueWidth)
		height := float64(max(len(labels), len(values)))*leading + 6
		f.ensure(height)
		for n, line := range labels {
			f.doc.Text(f.margin, f.y+3+float64(n)*leading+size*0.85, Regular, size, f.theme.Muted, line)
		}
		for n, line := range values {
			f.doc.Text(f.margin+labelWidth, f.y+3+float64(n)*leading+size*0.85, Regular, size, f.theme.Text, line)
		}
		f.y += height
	}
}

// Wrap breaks text into lines no wider than width. Words longer than a line,
// such as long URLs, are broken after "/", "." or "-" where possible and
// otherwise between characters.
func Wrap(font Font, size float64, text string, width float64) []string {
	var lines []string
	for _, paragraph := range strings.Split(text, "\n") {
		lines = append(lines, wrapParagraph(font, size, paragraph, width)...)
	}
	return lines
}

func wrapParagraph(font Font, size float64, text string, width float64) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		candidate := word
		if line != "" {
			candidate = line + " " + word
		}
		if TextWidth(font, size, candidate) <= width {
			line = candidate
			continue
		}
		if line != "" {
			lines = append(lines, line)
			line = ""
		}
		for TextWidth(font, size, word) > width {
			cut := breakPoint(font, size, word, width)
			lines = append(lines, word[:cut])
			word = word[cut:]
		}
		line = word
	}
	return append(lines, line)
}

// breakPoint returns the byte index at which word is broken so that the
// first part fits into width.
func breakPoint(font Font, size float64, word string, width float64) int {
	fits, preferred := 0, 0
	for i, r := range word {
		end := i + utf8.RuneLen(r)
		if TextWidth(font, size, word[:end]) > width {
			break
		}
		fits = end
		if r == '/' || r == '.' || r == '-' {
			preferred = end
		}
	}
	if fits == 0 {
		_, first := utf8.DecodeRuneInString(word)
		return first
	}
	if preferred > fits/2 {
		return preferred
	}
	return fits
}
