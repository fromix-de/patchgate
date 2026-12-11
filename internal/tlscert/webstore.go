package tlscert

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// maxWebNames limits the host names and addresses of a web interface CSR.
const maxWebNames = 20

// WebStore holds the certificate of the web interface. It hands it to the
// TLS server, replaces it while the server runs and keeps a pending key
// with its certificate signing request until the signed certificate is
// installed. The pending files lie next to the key file.
type WebStore struct {
	certFile, keyFile string
	current           atomic.Pointer[tls.Certificate]
	// generation counts certificate changes; TLS sessions carry it, so
	// that sessions from before a change are not resumed.
	generation atomic.Uint64
	mu         sync.Mutex // serialises changes of the files
}

// NewWebStore returns a store that serves certificate, which was loaded
// from certFile and keyFile.
func NewWebStore(certFile, keyFile string, certificate tls.Certificate) *WebStore {
	store := &WebStore{certFile: certFile, keyFile: keyFile}
	store.current.Store(&certificate)
	return store
}

// GetCertificate serves the current certificate; it is the callback of
// tls.Config.
func (s *WebStore) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.current.Load(), nil
}

// serve puts certificate in use. Sessions created before are no longer
// resumed, so that every new connection receives the new certificate.
func (s *WebStore) serve(certificate *tls.Certificate) {
	s.current.Store(certificate)
	s.generation.Add(1)
}

func (s *WebStore) generationTag() []byte {
	return []byte("patchgate-certificate-generation=" + strconv.FormatUint(s.generation.Load(), 10))
}

// TLSConfig returns the TLS configuration of the web interface. It serves
// the current certificate and refuses to resume TLS sessions from before
// a certificate change: a resumed session sends no certificate, and the
// browser would keep showing the previous one.
func (s *WebStore) TLSConfig() *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.GetCertificate}
	config.WrapSession = func(state tls.ConnectionState, session *tls.SessionState) ([]byte, error) {
		session.Extra = append(session.Extra, s.generationTag())
		return config.EncryptTicket(state, session)
	}
	config.UnwrapSession = func(identity []byte, state tls.ConnectionState) (*tls.SessionState, error) {
		session, err := config.DecryptTicket(identity, state)
		if err != nil || session == nil {
			return session, err
		}
		current := s.generationTag()
		if !slices.ContainsFunc(session.Extra, func(extra []byte) bool { return bytes.Equal(extra, current) }) {
			return nil, nil // full handshake with the current certificate
		}
		return session, nil
	}
	return config
}

func (s *WebStore) pendingKeyFile() string { return s.keyFile + ".pending" }
func (s *WebStore) pendingCSRFile() string { return s.keyFile + ".csr" }

// WebStatus describes the certificate of the web interface.
type WebStatus struct {
	CertFile, KeyFile string
	Cert              *Certificate
	Names             []string // DNS names and IP addresses of the certificate
	SelfSigned        bool
	Pending           *Pending // open CSR, nil when there is none
}

// Status describes the served certificate and a pending CSR.
func (s *WebStore) Status() (WebStatus, error) {
	status := WebStatus{CertFile: s.certFile, KeyFile: s.keyFile}
	current := s.current.Load()
	if len(current.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(current.Certificate[0])
		if err != nil {
			return status, err
		}
		status.Cert = describeCert(leaf, len(current.Certificate)-1, nil)
		status.Names = certificateNames(leaf)
		// CheckSignatureFrom requires a CA; a server certificate signs
		// itself without being one.
		status.SelfSigned = leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	}
	csrPEM, err := os.ReadFile(s.pendingCSRFile())
	switch {
	case errors.Is(err, os.ErrNotExist):
		return status, nil
	case err != nil:
		return status, err
	}
	info, err := os.Stat(s.pendingCSRFile())
	if err != nil {
		return status, err
	}
	subject, kind, err := describeCSR(csrPEM)
	if err != nil {
		return status, fmt.Errorf("pending CSR: %w", err)
	}
	status.Pending = &Pending{Subject: subject, KeyType: kind, CreatedAt: info.ModTime(), CSR: string(csrPEM)}
	return status, nil
}

func certificateNames(cert *x509.Certificate) []string {
	names := slices.Clone(cert.DNSNames)
	for _, address := range cert.IPAddresses {
		names = append(names, address.String())
	}
	return names
}

// WebCSRRequest are the values of a CSR for the web interface.
type WebCSRRequest struct {
	CommonName   string
	Organization string
	DNSNames     []string
	Addresses    []netip.Addr
	KeyType      string
}

// Validate checks the request. Host names must be valid names; they are
// checked by the caller with the project's validator.
func (r WebCSRRequest) Validate() error {
	if err := (CSRRequest{CommonName: r.CommonName, Organization: r.Organization, KeyType: r.KeyType}).Validate(); err != nil {
		return err
	}
	if len(r.DNSNames)+len(r.Addresses) == 0 {
		return errors.New("at least one host name or IP address is required")
	}
	if len(r.DNSNames)+len(r.Addresses) > maxWebNames {
		return fmt.Errorf("at most %d host names and addresses", maxWebNames)
	}
	return nil
}

// CreateCSR creates a key and a CSR for a server certificate and stores
// both as pending. An existing pending pair is replaced.
func (s *WebStore) CreateCSR(request WebCSRRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	key, keyPEM, err := newKey(request.KeyType)
	if err != nil {
		return err
	}
	template := &x509.CertificateRequest{
		Subject:  CSRRequest{CommonName: request.CommonName, Organization: request.Organization}.subject(),
		DNSNames: request.DNSNames,
	}
	for _, address := range request.Addresses {
		template.IPAddresses = append(template.IPAddresses, net.IP(address.AsSlice()))
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeReplace(s.pendingKeyFile(), keyPEM, 0o600); err != nil {
		return err
	}
	return writeReplace(s.pendingCSRFile(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644)
}

// Install checks an uploaded server certificate against the pending key,
// writes certificate and key in place of the current ones and serves them
// at once. The previous pair is kept as .bak.
func (s *WebStore) Install(upload []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keyPEM, err := os.ReadFile(s.pendingKeyFile())
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("no pending key; create a CSR first")
	}
	if err != nil {
		return err
	}
	certPEM, err := prepareServerCertificate(upload, keyPEM, now)
	if err != nil {
		return err
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := backup(s.certFile); err != nil {
		return err
	}
	if err := backup(s.keyFile); err != nil {
		return err
	}
	if err := writeReplace(s.certFile, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.Rename(s.pendingKeyFile(), s.keyFile); err != nil {
		return fmt.Errorf("install key (the certificate file is already replaced, restore %s.bak): %w", s.certFile, err)
	}
	s.serve(&certificate)
	return removeIfExists(s.pendingCSRFile())
}

// prepareServerCertificate checks an uploaded certificate, optionally with
// its chain, against the pending key and returns the certificates to
// write. The upload must not contain a private key.
func prepareServerCertificate(upload, pendingKeyPEM []byte, now time.Time) ([]byte, error) {
	if len(upload) > maxPEMBytes {
		return nil, errors.New("the upload is too large")
	}
	certs, certPEM, keyBlock, err := splitPEM(upload)
	switch {
	case err != nil:
		return nil, err
	case keyBlock != nil:
		return nil, errors.New("the upload contains a private key; upload the certificate only")
	case len(certs) == 0:
		return nil, errors.New("no certificate in the upload")
	}
	block, _ := pem.Decode(pendingKeyPEM)
	if block == nil {
		return nil, errors.New("the pending key is unreadable")
	}
	key, err := parseKey(block)
	if err != nil {
		return nil, err
	}
	cert := certs[0]
	switch {
	case !samePublicKey(key.Public(), cert.PublicKey):
		return nil, errors.New("the certificate does not belong to the pending CSR")
	case cert.IsCA:
		return nil, errors.New("the certificate is a CA certificate; a server certificate is needed")
	case len(cert.ExtKeyUsage) > 0 && !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		return nil, errors.New("the certificate is not valid for TLS servers (extended key usage serverAuth)")
	case now.Before(cert.NotBefore) || !now.Before(cert.NotAfter):
		return nil, errors.New("the certificate is not valid now")
	}
	return certPEM, nil
}

// Discard removes the pending key and CSR.
func (s *WebStore) Discard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(removeIfExists(s.pendingKeyFile()), removeIfExists(s.pendingCSRFile()))
}

// Reload reads certificate and key again from their files, after they were
// replaced by hand, and serves them. On an error the current certificate
// stays in use.
func (s *WebStore) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	certificate, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return err
	}
	s.serve(&certificate)
	return nil
}

// writeReplace writes data to path through a temporary file in the same
// directory, so that readers never see a partial file.
func writeReplace(path string, data []byte, mode os.FileMode) error {
	temporary := path + ".tmp"
	if err := removeIfExists(temporary); err != nil {
		return err
	}
	if err := writeNew(temporary, data, mode); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return nil
}

// backup copies path to path.bak, keeping its mode.
func backup(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return writeReplace(path+".bak", data, info.Mode().Perm())
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
