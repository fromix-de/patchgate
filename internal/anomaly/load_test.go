package anomaly

import (
	"testing"

	"github.com/fromix-de/patchgate/internal/locales"
)

func TestDescribeBlockSpikeUsesDecimalSeparatorOfLanguage(t *testing.T) {
	catalog, err := locales.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	detail := []string{"45", formatAverage(2.5)}
	want := map[string]string{
		"de": "45 Blockierungen in 24 Std., sonst Ø 2,5 pro Tag",
		"en": "45 blocks in 24 h, usually 2.5 per day",
	}
	for language, text := range want {
		if got := Describe(catalog.Translator(language), BlockSpike, detail); got != text {
			t.Errorf("%s: got %q, want %q", language, got, text)
		}
	}
}
