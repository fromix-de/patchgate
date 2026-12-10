package tlscert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// signCSR signs csrPEM with a fresh root as an intermediate CA.
func signCSR(t *testing.T, csrPEM []byte, isCA bool) []byte {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	block, _ := pem.Decode(csrPEM)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: request.Subject,
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.AddDate(1, 0, 0),
		IsCA: isCA, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if !isCA {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.MaxPathLenZero = false
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, request.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func checkMap(checks []Check) map[string]bool {
	result := map[string]bool{}
	for _, check := range checks {
		result[check.Name] = check.OK
	}
	return result
}

func TestCSRInstallAndInspect(t *testing.T) {
	if _, _, err := NewCSR(CSRRequest{CommonName: "bad\nname", KeyType: "ecdsa-p256"}); err == nil {
		t.Error("invalid common name accepted")
	}
	keyPEM, csrPEM, err := NewCSR(CSRRequest{CommonName: "patchGate Proxy CA", Organization: "Beispiel GmbH", KeyType: "ecdsa-p256"})
	if err != nil {
		t.Fatal(err)
	}
	subject, kind, err := describeCSR(csrPEM)
	if err != nil || !strings.Contains(subject, "patchGate Proxy CA") || kind != "ECDSA P-256" {
		t.Fatalf("csr = %q %q %v", subject, kind, err)
	}

	certPEM := signCSR(t, csrPEM, true)
	if _, err := PrepareInstall(append(append([]byte{}, certPEM...), keyPEM...), keyPEM, testNow); err == nil {
		t.Error("upload with a private key accepted")
	}
	if _, err := PrepareInstall(signCSR(t, csrPEM, false), keyPEM, testNow); err == nil {
		t.Error("non-CA certificate accepted")
	}
	otherKey, _, _ := NewCSR(CSRRequest{CommonName: "other", KeyType: "ecdsa-p256"})
	if _, err := PrepareInstall(certPEM, otherKey, testNow); err == nil {
		t.Error("certificate for another key accepted")
	}
	installed, err := PrepareInstall(certPEM, keyPEM, testNow)
	if err != nil {
		t.Fatal(err)
	}

	cert, checks, err := Inspect(append(installed, keyPEM...), nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	got := checkMap(checks)
	for _, name := range []string{CheckCA, CheckPathLen, CheckKeyMatch, CheckKeyPlain, CheckValid} {
		if !got[name] {
			t.Errorf("check %s failed: %+v", name, checks)
		}
	}
	if cert.KeyType != "ECDSA P-256" || strings.Contains(cert.PEM, "PRIVATE") || len(strings.Split(cert.Fingerprint, ":")) != 32 {
		t.Errorf("certificate = %+v", cert)
	}
	status := ModeStatus{Found: true, Cert: cert, Checks: checks}
	if !status.Usable() || !status.ExpiresWithin(testNow, 400*24*time.Hour) || status.ExpiresWithin(testNow, 30*24*time.Hour) {
		t.Error("status usable/expiry wrong")
	}

	// Separate key file with the wrong key; expired.
	_, checks, err = Inspect(installed, otherKey, testNow.AddDate(2, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	got = checkMap(checks)
	if got[CheckKeyMatch] || got[CheckValid] {
		t.Errorf("wrong key or expiry not detected: %+v", checks)
	}
	if (ModeStatus{Found: true, Cert: cert, Checks: checks}).Usable() {
		t.Error("unusable certificate reported usable")
	}
}

func TestPortLines(t *testing.T) {
	conf := `http_port 3128
# http_port 192.0.2.10:3128 ssl-bump name=sg_bump tls-cert=/old.pem
http_port 192.0.2.10:3129 ssl-bump name=sg_bump     tls-cert=/etc/squid/ssl/proxy-ca.pem     generate-host-certificates=on
include /etc/squid/conf.d/*.conf
`
	got := portLines(conf)
	want := []string{"http_port 3128", "http_port 192.0.2.10:3129 ssl-bump name=sg_bump tls-cert=/etc/squid/ssl/proxy-ca.pem generate-host-certificates=on"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if lines := portLines("include /etc/squid/conf.d/*.conf\n"); len(lines) != 0 {
		t.Errorf("lines without port: %q", lines)
	}
}

func TestNewCA(t *testing.T) {
	request := CARequest{CSRRequest: CSRRequest{CommonName: "patchGate Proxy CA", Organization: "Beispiel GmbH", KeyType: "rsa-3072"}, ValidityYears: 3}
	if _, _, err := NewCA(CARequest{CSRRequest: request.CSRRequest, ValidityYears: 2}, testNow); err == nil {
		t.Error("validity outside the offered choices accepted")
	}
	certPEM, keyPEM, err := NewCA(request, testNow)
	if err != nil {
		t.Fatal(err)
	}
	cert, checks, err := Inspect(certPEM, keyPEM, testNow)
	if err != nil {
		t.Fatal(err)
	}
	got := checkMap(checks)
	for _, name := range []string{CheckCA, CheckPathLen, CheckKeyMatch, CheckKeyPlain, CheckValid} {
		if !got[name] {
			t.Errorf("check %s failed: %+v", name, checks)
		}
	}
	if cert.Subject != cert.Issuer || !strings.Contains(cert.Subject, "patchGate Proxy CA") || cert.KeyType != "RSA 3072" {
		t.Errorf("certificate = %+v", cert)
	}
	if !cert.NotAfter.Equal(testNow.AddDate(3, 0, 0).Truncate(time.Second)) || cert.NotBefore.After(testNow) {
		t.Errorf("validity %v - %v", cert.NotBefore, cert.NotAfter)
	}
	der, err := FirstCertificateDER(cert.PEM)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := x509.ParseCertificate(der); err != nil || parsed.Subject.CommonName != "patchGate Proxy CA" {
		t.Errorf("DER = %v %v", parsed, err)
	}
}

func TestGate(t *testing.T) {
	answer := `{"status":{"modes":{"manual":{"found":false},"local_ca":{"found":true,"cert":{"subject":"CN=x"},"checks":[{"name":"ca","ok":true,"required":true}]}}}}`
	client := NewClientWithRunner("/etc/patchgate/config.yaml", func(context.Context, []string, []byte) ([]byte, error) {
		return []byte(answer), nil
	})
	enabled, mode, listen := true, "local_ca", "192.0.2.10:3128"
	gate := NewGate(client, func() Switch { return Switch{Enabled: enabled, Mode: mode, Listen: listen} })
	if gate.Active() {
		t.Error("active before the helper reported a status")
	}
	if _, err := client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !gate.Active() {
		t.Errorf("not active with a usable certificate: %+v", gate.State())
	}
	mode = "manual"
	if gate.Active() {
		t.Error("active although the manual mode has no certificate")
	}
	mode, enabled = "local_ca", false
	if gate.Active() {
		t.Error("active although the switch is off")
	}
	enabled, listen = true, "3128"
	if gate.Active() {
		t.Error("active although the proxy port has no address")
	}
}
