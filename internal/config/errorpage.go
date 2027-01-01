package config

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrorPage is what the error pages of the proxy say about its operator, so
// that whoever sees one knows where it comes from and whom to ask.
type ErrorPage struct {
	Organization string `yaml:"organization"`
	Contact      string `yaml:"contact"`
	// Note is free text, for example how to request an approval.
	Note string `yaml:"note"`
	// Language of the pages; empty is the default language of the web
	// interface.
	Language string `yaml:"language"`
}

// Limits of the texts, in characters.
const (
	MaxErrorPageLine = 200
	MaxErrorPageNote = 1000
)

// ErrErrorPage is returned for texts that are too long or not printable.
var ErrErrorPage = errors.New("error page: organization and contact are single lines of at most 200 characters, the note has at most 1000")

// Validate checks the texts.
func (p ErrorPage) Validate() error {
	if !printable(p.Organization, MaxErrorPageLine) || !printable(p.Contact, MaxErrorPageLine) ||
		!printable(strings.ReplaceAll(p.Note, "\n", ""), MaxErrorPageNote) {
		return ErrErrorPage
	}
	return nil
}

func printable(text string, limit int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= limit &&
		!strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) })
}
