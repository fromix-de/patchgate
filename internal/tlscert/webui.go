package tlscert

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"time"
)

// webValidityYears is the lifetime of a self-signed web interface
// certificate.
const webValidityYears = 5

// WebCertificate loads the certificate of the web interface from certFile
// and keyFile. When neither file exists, it creates a self-signed
// certificate for names and addresses, stores it and reports true.
func WebCertificate(certFile, keyFile string, names []string, addresses []net.IP, now time.Time) (tls.Certificate, bool, error) {
	certExists, err := exists(certFile)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	keyExists, err := exists(keyFile)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	if certExists || keyExists {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, false, fmt.Errorf("web interface certificate: %w", err)
		}
		return certificate, false, nil
	}
	certPEM, keyPEM, err := newWebCertificate(names, addresses, now)
	if err != nil {
		return tls.Certificate{}, false, fmt.Errorf("create web interface certificate: %w", err)
	}
	if err := writeNew(keyFile, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, false, err
	}
	if err := writeNew(certFile, certPEM, 0o644); err != nil {
		return tls.Certificate{}, false, errors.Join(err, os.Remove(keyFile))
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	return certificate, true, err
}

// newWebCertificate creates a key and a self-signed server certificate. The
// first name is the subject.
func newWebCertificate(names []string, addresses []net.IP, now time.Time) (certPEM, keyPEM []byte, err error) {
	if len(names) == 0 {
		return nil, nil, errors.New("no host name")
	}
	key, keyPEM, err := newKey(keyECDSA)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, IPAddresses: addresses,
		NotBefore: now.Add(-clockSkew), NotAfter: now.AddDate(webValidityYears, 0, 0),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// writeNew creates path with data and fails when it exists.
func writeNew(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(err, file.Close(), os.Remove(path))
	}
	return file.Close()
}
