package tlscert

import (
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebCertificateIsCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "webui.crt"), filepath.Join(dir, "webui.key")
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	addresses := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(192, 0, 2, 10)}

	created, isNew, err := WebCertificate(certFile, keyFile, []string{"proxy01", "localhost"}, addresses, now)
	if err != nil || !isNew {
		t.Fatalf("create: %v, new %v", err, isNew)
	}
	leaf, err := x509.ParseCertificate(created.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "proxy01" || leaf.VerifyHostname("192.0.2.10") != nil || leaf.VerifyHostname("localhost") != nil {
		t.Fatalf("names: %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if !leaf.NotAfter.Equal(now.AddDate(webValidityYears, 0, 0)) {
		t.Fatalf("not after %v", leaf.NotAfter)
	}

	loaded, isNew, err := WebCertificate(certFile, keyFile, []string{"other"}, nil, now)
	if err != nil || isNew || string(loaded.Certificate[0]) != string(created.Certificate[0]) {
		t.Fatalf("reuse: %v, new %v", err, isNew)
	}
}

func TestWebCertificateRejectsHalfAPair(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "webui.crt"), filepath.Join(dir, "webui.key")
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WebCertificate(certFile, keyFile, []string{"proxy01"}, nil, time.Now()); err == nil {
		t.Fatal("a key without certificate was accepted")
	}
	if _, err := os.Stat(certFile); err == nil {
		t.Fatal("certificate created next to an existing key")
	}
}
