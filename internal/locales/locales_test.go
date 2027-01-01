package locales

import (
	"testing"

	"github.com/fromix-de/libgate/i18n/i18ntest"
)

func TestTexts(t *testing.T) { i18ntest.Check(t, files) }
