package report

import (
	_ "embed"

	"github.com/fromix-de/libgate/systemdoc"
)

//go:embed grundschutz.yaml
var grundschutz []byte

// Baseline returns the assignment of patchGate to IT-Grundschutz.
func Baseline() (*systemdoc.Table, error) { return systemdoc.ProductTable(grundschutz, "de", "en") }
