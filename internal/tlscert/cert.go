// Package tlscert inspects and creates the CA certificates Squid uses for
// TLS inspection. There is one certificate per mode (see config.TLSModes):
// placed by hand, installed from a CSR, or a local root CA.
//
// The private key must never be readable by the web interface. Everything
// that touches it runs in a helper: the patchGate binary started by doas
// as root ("patchgate -config <file> tls <action>"). The helper reads its
// paths from the root-owned config.yaml, takes input on stdin and answers
// with JSON that contains no key material. The web interface talks to it
// through Client.
//
// WebCertificate provides the certificate of the web interface itself.
package tlscert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Check names, also i18n keys (cert.check.<name>).
const (
	CheckCA        = "ca"          // basicConstraints CA:TRUE, may sign certificates
	CheckPathLen   = "pathlen"     // pathLen 0 (recommended)
	CheckKeyMatch  = "key_match"   // the key belongs to the certificate
	CheckKeyPlain  = "key_plain"   // the key is not protected by a passphrase
	CheckValid     = "valid"       // within the validity period
	CheckKeyPerms  = "key_perms"   // key file only readable by Squid's user (recommended)
	CheckChain     = "chain"       // informational: further certificates
	maxPEMBytes    = 64 << 10      // limit for uploaded certificates
	maxNameRunes   = 64            // CN and O of a CSR or CA
	keyECDSA       = "ecdsa-p256"  // key types offered for a CSR or CA
	keyRSA         = "rsa-3072"    //
	pendingKeyName = "pending.key" // key of an open CSR, in the csr directory
	pendingCSRName = "pending.csr"
	clockSkew      = time.Hour // a new CA is valid from now minus clockSkew
)

// KeyTypes are the key types a CSR or a CA can be created with.
var KeyTypes = []string{keyECDSA, keyRSA}

// ValidityYears are the lifetimes offered for a local CA; the first one is
// the default.
var ValidityYears = []int{1, 3, 5, 10}

var namePattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._&,()+:/-]*$`)

// Check is one test of the active certificate. Required checks make the
// certificate unusable when they fail; the others are recommendations.
type Check struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
}

// Certificate describes a certificate without its key.
type Certificate struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	KeyType     string    `json:"key_type"`
	Fingerprint string    `json:"fingerprint"`
	Chain       int       `json:"chain"` // further certificates after the first
	PEM         string    `json:"pem"`   // certificates only, never the key
}

// Pending is a CSR whose signed certificate has not been installed yet.
type Pending struct {
	Subject   string    `json:"subject"`
	KeyType   string    `json:"key_type"`
	CreatedAt time.Time `json:"created_at"`
	CSR       string    `json:"csr"`
}

// ModeStatus describes the certificate of one mode.
type ModeStatus struct {
	CertFile string       `json:"cert_file"`
	KeyFile  string       `json:"key_file"`
	Found    bool         `json:"found"`
	Problem  string       `json:"problem,omitempty"` // why nothing usable was found
	Cert     *Certificate `json:"cert,omitempty"`
	Checks   []Check      `json:"checks,omitempty"`
}

// Status is what the helper reports about the certificates.
type Status struct {
	Modes   map[string]ModeStatus `json:"modes"`
	Pending *Pending              `json:"pending,omitempty"` // open CSR of the csr mode
	// PortLines are http_port and https_port lines in Squid's main
	// configuration. patchGate writes the proxy port itself; such lines
	// would collide with it.
	PortLines []string  `json:"port_lines,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// Mode returns the status of one certificate mode.
func (s Status) Mode(mode string) ModeStatus {
	return s.Modes[mode]
}

// Usable reports whether a certificate was found and every required check
// passed.
func (s ModeStatus) Usable() bool {
	if !s.Found || s.Cert == nil {
		return false
	}
	for _, check := range s.Checks {
		if check.Required && !check.OK {
			return false
		}
	}
	return true
}

// ExpiresWithin reports whether the certificate expires before now+d.
func (s ModeStatus) ExpiresWithin(now time.Time, d time.Duration) bool {
	return s.Cert != nil && s.Cert.NotAfter.Before(now.Add(d))
}

// splitPEM separates certificates and the first private key of data.
func splitPEM(data []byte) (certs []*x509.Certificate, certPEM []byte, keyBlock *pem.Block, err error) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			cert, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr != nil {
				return nil, nil, nil, fmt.Errorf("certificate: %w", parseErr)
			}
			certs = append(certs, cert)
			certPEM = append(certPEM, pem.EncodeToMemory(block)...)
		case strings.HasSuffix(block.Type, "PRIVATE KEY") && keyBlock == nil:
			keyBlock = block
		}
	}
	return certs, certPEM, keyBlock, nil
}

// parseKey reads a private key block. Encrypted keys are reported as such.
func parseKey(block *pem.Block) (crypto.Signer, error) {
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["Proc-Type"] != "" {
		return nil, errEncryptedKey
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key")
}

var errEncryptedKey = errors.New("the private key is protected by a passphrase")

func describeCert(cert *x509.Certificate, chain int, certPEM []byte) *Certificate {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for index, b := range sum {
		parts[index] = fmt.Sprintf("%02X", b)
	}
	return &Certificate{
		Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
		KeyType: keyType(cert.PublicKey), Fingerprint: strings.Join(parts, ":"),
		Chain: chain, PEM: string(certPEM),
	}
}

func keyType(key any) string {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

func samePublicKey(a, b any) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if key, ok := a.(equaler); ok {
		return key.Equal(b)
	}
	return false
}

// Inspect checks a certificate file and, when the key is in its own file,
// the key file. keyData is nil when the key is part of certData.
func Inspect(certData, keyData []byte, now time.Time) (*Certificate, []Check, error) {
	certs, certPEM, keyBlock, err := splitPEM(certData)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no certificate in the file")
	}
	if keyData != nil {
		_, _, keyBlock, err = splitPEM(keyData)
		if err != nil {
			return nil, nil, err
		}
	}
	cert := certs[0]
	info := describeCert(cert, len(certs)-1, certPEM)
	checks := []Check{
		{Name: CheckCA, Required: true, OK: cert.IsCA && cert.BasicConstraintsValid && cert.KeyUsage&x509.KeyUsageCertSign != 0},
		{Name: CheckPathLen, OK: cert.BasicConstraintsValid && cert.MaxPathLen == 0 && cert.MaxPathLenZero},
		{Name: CheckValid, Required: true, OK: !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)},
	}
	keyMatch := Check{Name: CheckKeyMatch, Required: true}
	keyPlain := Check{Name: CheckKeyPlain, Required: true}
	switch {
	case keyBlock == nil:
		keyMatch.Detail = "missing"
		keyPlain.Detail = "missing"
	default:
		signer, keyErr := parseKey(keyBlock)
		switch {
		case errors.Is(keyErr, errEncryptedKey):
			keyMatch.Detail = "encrypted"
		case keyErr != nil:
			keyPlain.OK = true
			keyMatch.Detail = keyErr.Error()
		default:
			keyPlain.OK = true
			keyMatch.OK = samePublicKey(signer.Public(), cert.PublicKey)
		}
	}
	checks = append(checks, keyMatch, keyPlain, Check{Name: CheckChain, OK: true, Detail: fmt.Sprint(len(certs) - 1)})
	return info, checks, nil
}

// CSRRequest are the values of a new CSR.
type CSRRequest struct {
	CommonName   string `json:"common_name"`
	Organization string `json:"organization"`
	KeyType      string `json:"key_type"`
}

// Validate checks the request.
func (r CSRRequest) Validate() error {
	if !validName(r.CommonName) {
		return errors.New("invalid common name")
	}
	if r.Organization != "" && !validName(r.Organization) {
		return errors.New("invalid organization")
	}
	for _, keyType := range KeyTypes {
		if r.KeyType == keyType {
			return nil
		}
	}
	return errors.New("invalid key type")
}

func validName(value string) bool {
	return value == strings.TrimSpace(value) && len([]rune(value)) <= maxNameRunes && namePattern.MatchString(value)
}

// subject returns the distinguished name of the request.
func (r CSRRequest) subject() pkix.Name {
	subject := pkix.Name{CommonName: r.CommonName}
	if r.Organization != "" {
		subject.Organization = []string{r.Organization}
	}
	return subject
}

// newKey creates a private key of a type from KeyTypes and returns it with
// its PKCS#8 PEM encoding.
func newKey(keyType string) (crypto.Signer, []byte, error) {
	var key crypto.Signer
	var err error
	switch keyType {
	case keyRSA:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// NewCSR creates a key and a CSR for an intermediate CA. It returns both as
// PEM.
func NewCSR(request CSRRequest) (keyPEM, csrPEM []byte, err error) {
	if err := request.Validate(); err != nil {
		return nil, nil, err
	}
	key, keyPEM, err := newKey(request.KeyType)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: request.subject()}, key)
	if err != nil {
		return nil, nil, err
	}
	return keyPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// CARequest are the values of a new local root CA.
type CARequest struct {
	CSRRequest
	ValidityYears int `json:"validity_years"`
}

// Validate checks the request.
func (r CARequest) Validate() error {
	if err := r.CSRRequest.Validate(); err != nil {
		return err
	}
	for _, years := range ValidityYears {
		if r.ValidityYears == years {
			return nil
		}
	}
	return errors.New("invalid validity")
}

// NewCA creates a key and a self-signed root CA certificate that may only
// sign end-entity certificates (pathLen 0). It returns both as PEM.
func NewCA(request CARequest, now time.Time) (certPEM, keyPEM []byte, err error) {
	if err := request.Validate(); err != nil {
		return nil, nil, err
	}
	key, keyPEM, err := newKey(request.KeyType)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: request.subject(),
		NotBefore: now.Add(-clockSkew), NotAfter: now.AddDate(request.ValidityYears, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

// FirstCertificateDER returns the first certificate of a PEM bundle in DER
// form, as used by .crt files for client distribution.
func FirstCertificateDER(certPEM string) ([]byte, error) {
	rest := []byte(certPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no certificate")
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, nil
		}
	}
}

// describeCSR reads subject and key type of a CSR.
func describeCSR(csrPEM []byte) (subject, keyKind string, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return "", "", errors.New("no CSR")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", err
	}
	return request.Subject.String(), keyType(request.PublicKey), nil
}

// PrepareInstall checks an uploaded certificate against the pending key and
// returns the certificates to write, the signed one first. The upload must
// not contain a private key.
func PrepareInstall(upload, pendingKeyPEM []byte, now time.Time) ([]byte, error) {
	if len(upload) > maxPEMBytes {
		return nil, errors.New("the upload is too large")
	}
	certs, certPEM, keyBlock, err := splitPEM(upload)
	if err != nil {
		return nil, err
	}
	if keyBlock != nil {
		return nil, errors.New("the upload contains a private key; upload the certificate only")
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in the upload")
	}
	block, _ := pem.Decode(pendingKeyPEM)
	if block == nil {
		return nil, errors.New("no pending key; create a CSR first")
	}
	key, err := parseKey(block)
	if err != nil {
		return nil, err
	}
	cert := certs[0]
	switch {
	case !samePublicKey(key.Public(), cert.PublicKey):
		return nil, errors.New("the certificate does not belong to the pending CSR")
	case !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, errors.New("the certificate is not a CA certificate (CA:TRUE, keyCertSign)")
	case now.Before(cert.NotBefore) || !now.Before(cert.NotAfter):
		return nil, errors.New("the certificate is not valid now")
	}
	return certPEM, nil
}
