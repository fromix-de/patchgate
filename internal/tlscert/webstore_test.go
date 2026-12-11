package tlscert

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestWebStore(t *testing.T) (*WebStore, string) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "webui.crt"), filepath.Join(dir, "webui.key")
	certificate, _, err := WebCertificate(certFile, keyFile, []string{"proxy01"}, nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return NewWebStore(certFile, keyFile, certificate), dir
}

func servedFingerprint(t *testing.T, store *WebStore) string {
	t.Helper()
	certificate, err := store.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return string(certificate.Certificate[0])
}

func TestWebStoreInstallsSignedCertificate(t *testing.T) {
	store, _ := newTestWebStore(t)
	status, err := store.Status()
	if err != nil || !status.SelfSigned || status.Pending != nil || strings.Join(status.Names, ",") != "proxy01" {
		t.Fatalf("status %+v, %v", status, err)
	}
	if err := store.Install([]byte("x"), testNow); err == nil {
		t.Fatal("install without pending key accepted")
	}

	request := WebCSRRequest{CommonName: "proxy01.example.lan", KeyType: keyECDSA,
		DNSNames: []string{"proxy01.example.lan"}, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
	if err := store.CreateCSR(request); err != nil {
		t.Fatal(err)
	}
	if status, err = store.Status(); err != nil || status.Pending == nil || !strings.Contains(status.Pending.Subject, "proxy01.example.lan") {
		t.Fatalf("pending %+v, %v", status.Pending, err)
	}
	before := servedFingerprint(t, store)

	if err := store.Install(signCSR(t, []byte(status.Pending.CSR), true), testNow); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("CA certificate accepted: %v", err)
	}
	other, _ := newTestWebStore(t)
	if err := other.CreateCSR(request); err != nil {
		t.Fatal(err)
	}
	otherStatus, _ := other.Status()
	if err := store.Install(signCSR(t, []byte(otherStatus.Pending.CSR), false), testNow); err == nil {
		t.Fatal("certificate of another key accepted")
	}
	signed := signCSR(t, []byte(status.Pending.CSR), false)
	if err := store.Install(signed, testNow.AddDate(2, 0, 0)); err == nil {
		t.Fatal("expired certificate accepted")
	}
	if servedFingerprint(t, store) != before {
		t.Fatal("rejected upload changed the served certificate")
	}

	if err := store.Install(signed, testNow); err != nil {
		t.Fatal(err)
	}
	if servedFingerprint(t, store) == before {
		t.Fatal("served certificate was not replaced")
	}
	if status, err = store.Status(); err != nil || status.SelfSigned || status.Pending != nil {
		t.Fatalf("after install %+v, %v", status, err)
	}
	for _, name := range []string{store.certFile + ".bak", store.keyFile + ".bak"} {
		if _, err := os.Stat(name); err != nil {
			t.Fatalf("backup missing: %v", err)
		}
	}
	if _, err := os.Stat(store.pendingKeyFile()); !os.IsNotExist(err) {
		t.Fatalf("pending key left: %v", err)
	}
}

func TestWebStoreDiscardAndReload(t *testing.T) {
	store, dir := newTestWebStore(t)
	if err := store.CreateCSR(WebCSRRequest{CommonName: "proxy01", KeyType: keyECDSA, DNSNames: []string{"proxy01"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Discard(); err != nil {
		t.Fatal(err)
	}
	if status, err := store.Status(); err != nil || status.Pending != nil {
		t.Fatalf("pending after discard: %+v, %v", status.Pending, err)
	}
	if err := (WebCSRRequest{CommonName: "proxy01", KeyType: keyECDSA}).Validate(); err == nil {
		t.Fatal("CSR without names accepted")
	}

	// A pair replaced by hand is served after a reload; a broken one is not.
	before := servedFingerprint(t, store)
	if err := os.WriteFile(store.keyFile, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err == nil || servedFingerprint(t, store) != before {
		t.Fatalf("broken pair loaded: %v", err)
	}
	for _, name := range []string{"webui.crt", "webui.key"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := WebCertificate(store.certFile, store.keyFile, []string{"proxy02"}, nil, testNow); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil || servedFingerprint(t, store) == before {
		t.Fatalf("reload: %v", err)
	}
}

// handshake connects to address with cache and returns whether the session
// was resumed and the certificate the client sees.
func handshake(t *testing.T, address string, cache tls.ClientSessionCache) (bool, []byte) {
	t.Helper()
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, ClientSessionCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Reading receives the session ticket the server sends after the
	// handshake (TLS 1.3).
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	return state.DidResume, state.PeerCertificates[0].Raw
}

func TestWebStoreRefusesSessionsAfterCertificateChange(t *testing.T) {
	store, _ := newTestWebStore(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", store.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("x"))
			_ = conn.Close()
		}
	}()
	cache := tls.NewLRUClientSessionCache(4)
	address := listener.Addr().String()
	if resumed, _ := handshake(t, address, cache); resumed {
		t.Fatal("first connection resumed")
	}
	if resumed, _ := handshake(t, address, cache); !resumed {
		t.Fatal("unchanged certificate: session not resumed")
	}

	other := t.TempDir()
	certFile, keyFile := filepath.Join(other, "webui.crt"), filepath.Join(other, "webui.key")
	replacement, _, err := WebCertificate(certFile, keyFile, []string{"proxy02"}, nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for source, target := range map[string]string{certFile: store.certFile, keyFile: store.keyFile} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	resumed, served := handshake(t, address, cache)
	if resumed {
		t.Error("session from before the certificate change was resumed")
	}
	if !bytes.Equal(served, replacement.Certificate[0]) {
		t.Error("client does not see the new certificate")
	}
}
