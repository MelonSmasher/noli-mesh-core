package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

func fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

func makeIdentity() ([]byte, []byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := issueCertificate(key)
	return der, cert, err
}

func issueCertificate(key ed25519.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Noli application identity"},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
}

func loadIdentity(state *diskState) (tls.Certificate, string, error) {
	key, err := x509.ParsePKCS8PrivateKey(state.Key)
	if err != nil {
		return tls.Certificate{}, "", errors.New("invalid application identity")
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return tls.Certificate{}, "", errors.New("invalid application key type")
	}
	cert, err := x509.ParseCertificate(state.Certificate)
	if err != nil {
		return tls.Certificate{}, "", errors.New("invalid application certificate")
	}
	public, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, ed.Public().(ed25519.PublicKey)) {
		return tls.Certificate{}, "", errors.New("application identity does not match certificate")
	}
	// Renew the certificate, never the pinned application key.
	if time.Until(cert.NotAfter) < 30*24*time.Hour {
		state.Certificate, err = issueCertificate(ed)
		if err != nil {
			return tls.Certificate{}, "", errors.New("cannot renew application certificate")
		}
		cert, err = x509.ParseCertificate(state.Certificate)
		if err != nil {
			return tls.Certificate{}, "", errors.New("invalid renewed certificate")
		}
	}
	if err := validCertificate(cert); err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{state.Certificate}, PrivateKey: ed, Leaf: cert}, fingerprint(cert.RawSubjectPublicKeyInfo), nil
}

func validCertificate(cert *x509.Certificate) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return errors.New("application certificate expired or not yet valid")
	}
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("invalid application certificate key")
	}
	client, server := false, false
	for _, usage := range cert.ExtKeyUsage {
		client = client || usage == x509.ExtKeyUsageClientAuth
		server = server || usage == x509.ExtKeyUsageServerAuth
	}
	if !client || !server || len(cert.UnhandledCriticalExtensions) != 0 {
		return errors.New("invalid application certificate usage")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return errors.New("invalid application certificate signature")
	}
	return nil
}

func verifyCertificate(raw [][]byte, pin []byte) error {
	if len(raw) != 1 {
		return errors.New("one application certificate required")
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return errors.New("invalid application certificate")
	}
	if err := validCertificate(cert); err != nil {
		return err
	}
	if pin != nil && !bytes.Equal(cert.RawSubjectPublicKeyInfo, pin) {
		return errors.New("paired application key changed; explicit re-pairing required")
	}
	return nil
}

func (r *networkRun) serverTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{r.identity}, ClientAuth: tls.RequireAnyClientCert,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { return verifyCertificate(raw, nil) },
	}
}

func (r *networkRun) clientTLS(pin []byte) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{r.identity}, NextProtos: []string{"http/1.1"},
		// Application SPKI pins replace public CA/DNS trust. Initial pairing is
		// provisional until both humans confirm a channel-bound compare code.
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { return verifyCertificate(raw, pin) },
	}
}
