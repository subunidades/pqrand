package pqsec

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
)

// Save writes a certificate and its unencrypted private key (mode 0600).
// It refuses to overwrite existing files.
func Save(c tls.Certificate, certPath, keyPath string) error {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	if err := write(certPath, "CERTIFICATE", c.Certificate[0], 0o644); err != nil {
		return err
	}
	return write(keyPath, "PRIVATE KEY", key, 0o600)
}

// SaveCert writes the public CA certificate. Load it with
// x509.CertPool.AppendCertsFromPEM.
func (ca *CA) SaveCert(path string) error {
	return write(path, "CERTIFICATE", ca.cert.Raw, 0o644)
}

func write(path, kind string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: kind, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
