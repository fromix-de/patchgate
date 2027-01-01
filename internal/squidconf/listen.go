package squidconf

import (
	"strings"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/libgate/gatectl"

	"github.com/fromix-de/patchgate/internal/config"
)

// MovedListen returns the proxy port of the generated file if gatectl moved
// it to other addresses, together with the card of the role INT or its
// addresses. The mark is gone as soon as patchGate writes the file again.
func MovedListen(conf string) (string, bool) {
	_, rest, found := strings.Cut(conf, "\n"+gatectl.ListenMark+"\n")
	if !found {
		return "", false
	}
	var listen []string
	for line := range strings.Lines(rest) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "http_port" {
			break
		}
		listen = append(listen, fields[1])
	}
	value := strings.Join(listen, " ")
	return value, config.ValidateProxyListen(value, false) == nil
}

// MarkListen puts the mark of gatectl before the proxy port again, for a
// port that is not stored in the settings yet.
func MarkListen(files activate.Files, layout Layout) {
	content := string(files[layout.ConfFile])
	files[layout.ConfFile] = []byte(strings.Replace(content, "\nhttp_port ", "\n"+gatectl.ListenMark+"\nhttp_port ", 1))
}
