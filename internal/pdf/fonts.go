package pdf

import "unicode/utf8"

// Font is one of the standard fonts the writer uses. Standard fonts are
// built into every PDF viewer, so no font file is embedded.
type Font int

// Fonts.
const (
	Regular Font = iota
	Bold
	Mono // Courier, for destinations as in the web interface
)

func (f Font) baseName() string {
	switch f {
	case Bold:
		return "Helvetica-Bold"
	case Mono:
		return "Courier"
	default:
		return "Helvetica"
	}
}

// monoWidth is the width of every Courier character in 1/1000 of the size.
const monoWidth = 600

// Character widths in 1/1000 of the font size for the bytes 32 to 255 in
// WinAnsiEncoding, taken from Adobe's Core 14 AFM files for Helvetica and
// Helvetica-Bold.
var widths = [2][224]uint16{
	{
		278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556,
		556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
		667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
		556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 556,
		556, 0, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 0, 611, 0, 0, 222, 222, 333, 333, 350, 556, 1000,
		333, 1000, 500, 333, 944, 0, 500, 667, 278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333,
		400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722,
		667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
		556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584,
		611, 556, 556, 556, 556, 500, 556, 500,
	},
	{
		278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556,
		556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
		667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611,
		611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 556,
		556, 0, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 0, 611, 0, 0, 278, 278, 500, 500, 350, 556, 1000,
		333, 1000, 556, 333, 944, 0, 500, 667, 278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333,
		400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722,
		667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
		556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584,
		611, 611, 611, 611, 611, 556, 611, 556,
	},
}

// winAnsiExtra maps the characters of WinAnsiEncoding between 0x80 and 0x9F,
// where it differs from ISO 8859-1.
var winAnsiExtra = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89,
	'Š': 0x8A, '‹': 0x8B, 'Œ': 0x8C, 'Ž': 0x8E, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95,
	'–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9A, '›': 0x9B, 'œ': 0x9C, 'ž': 0x9E, 'Ÿ': 0x9F,
}

// encode converts UTF-8 text to WinAnsiEncoding. Characters the encoding
// does not contain become '?', control characters become spaces.
func encode(text string) []byte {
	encoded := make([]byte, 0, len(text))
	for _, r := range text {
		switch {
		case r == utf8.RuneError:
			encoded = append(encoded, '?')
		case r < 0x20 || r == 0x7F:
			encoded = append(encoded, ' ')
		case r < 0x80 || (r >= 0xA0 && r <= 0xFF):
			encoded = append(encoded, byte(r))
		default:
			if b, ok := winAnsiExtra[r]; ok {
				encoded = append(encoded, b)
			} else {
				encoded = append(encoded, '?')
			}
		}
	}
	return encoded
}

// TextWidth returns the width of text in points.
func TextWidth(font Font, size float64, text string) float64 {
	return encodedWidth(font, size, encode(text))
}

func encodedWidth(font Font, size float64, encoded []byte) float64 {
	if font == Mono {
		return float64(len(encoded)*monoWidth) * size / 1000
	}
	total := 0
	for _, b := range encoded {
		total += int(widths[font][b-32])
	}
	return float64(total) * size / 1000
}
