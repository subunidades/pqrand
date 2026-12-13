// Package pqsec provides post-quantum mutual TLS: TLS 1.3 only,
// SecP384r1+ML-KEM-1024 hybrid key exchange and ML-DSA-87 certificates.
package pqsec

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// CA is a private certificate authority. Keep it away from your servers.
type CA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

// NewCA creates an in-memory CA valid for one year.
func NewCA(name string) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	t := template(name, 365*24*time.Hour)
	t.IsCA, t.BasicConstraintsValid, t.MaxPathLenZero = true, true, true
	t.KeyUsage = x509.KeyUsageCertSign
	cert, err := sign(t, t, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	return &CA{cert, key}, nil
}

// Pool returns the trust pool both peers must use.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// IssueServer issues a 24-hour server certificate for a DNS name.
func (ca *CA) IssueServer(dnsName string) (tls.Certificate, error) {
	t := template(dnsName, 24*time.Hour)
	t.DNSNames = []string{dnsName}
	return ca.issue(t, x509.ExtKeyUsageServerAuth)
}

// IssueClient issues a 24-hour client certificate.
func (ca *CA) IssueClient(name string) (tls.Certificate, error) {
	return ca.issue(template(name, 24*time.Hour), x509.ExtKeyUsageClientAuth)
}

func (ca *CA) issue(t *x509.Certificate, use x509.ExtKeyUsage) (tls.Certificate, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return tls.Certificate{}, err
	}
	t.KeyUsage = x509.KeyUsageDigitalSignature
	t.ExtKeyUsage = []x509.ExtKeyUsage{use}
	cert, err := sign(t, ca.cert, key.PublicKey(), ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, nil
}

// ServerConfig requires a client certificate signed by a CA in roots.
func ServerConfig(cert tls.Certificate, roots *x509.CertPool) *tls.Config {
	c := base(cert)
	c.ClientCAs = roots
	c.ClientAuth = tls.RequireAndVerifyClientCert
	return c
}

// ClientConfig verifies the server against roots and serverName.
func ClientConfig(cert tls.Certificate, roots *x509.CertPool, serverName string) *tls.Config {
	c := base(cert)
	c.RootCAs = roots
	c.ServerName = serverName
	return c
}

func base(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		CurvePreferences:       []tls.CurveID{tls.SecP384r1MLKEM1024},
		SessionTicketsDisabled: true,
		VerifyConnection:       requireMLDSA87,
	}
}

// requireMLDSA87 rejects any verified chain containing a weaker key.
func requireMLDSA87(s tls.ConnectionState) error {
	for _, chain := range s.VerifiedChains {
		ok := true
		for _, c := range chain {
			k, is := c.PublicKey.(*mldsa.PublicKey)
			ok = ok && is && k.Parameters() == mldsa.MLDSA87()
		}
		if ok {
			return nil
		}
	}
	return errors.New("pqsec: peer chain is not entirely ML-DSA-87")
}

func template(name string, life time.Duration) *x509.Certificate {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	now := time.Now()
	return &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(life),
	}
}

func sign(t, parent *x509.Certificate, pub *mldsa.PublicKey, key *mldsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, t, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
