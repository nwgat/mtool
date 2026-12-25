package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type keygenOptions struct {
	outDir     string
	hosts      string
	days       int
	clientName string
	clientOnly bool
}

func runKeygen(opts keygenOptions) error {
	if err := os.MkdirAll(opts.outDir, 0o700); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	validFor := time.Duration(opts.days) * 24 * time.Hour

	caCertPath := filepath.Join(opts.outDir, "ca.crt")
	caKeyPath := filepath.Join(opts.outDir, "ca.key")

	var caCert *x509.Certificate
	var caKey ed25519.PrivateKey
	var err error

	if opts.clientOnly {
		caCert, caKey, err = loadCertAndKey(caCertPath, caKeyPath)
		if err != nil {
			return fmt.Errorf("load existing CA: %w", err)
		}
	} else {
		caCert, caKey, err = generateCA(validFor)
		if err != nil {
			return err
		}
		if err := writeCertPEM(caCertPath, caCert.Raw, 0o644); err != nil {
			return err
		}
		if err := writeKeyPEM(caKeyPath, caKey, 0o600); err != nil {
			return err
		}

		srvCertDER, srvKey, err := generateLeafCert(caCert, caKey, "mtool-server", splitHosts(opts.hosts), validFor, true)
		if err != nil {
			return err
		}
		if err := writeCombinedPEM(filepath.Join(opts.outDir, "server.pem"), srvCertDER, srvKey, 0o600); err != nil {
			return err
		}
	}

	name := opts.clientName
	if name == "" {
		name = "client"
	}
	cliCertDER, cliKey, err := generateLeafCert(caCert, caKey, name, nil, validFor, false)
	if err != nil {
		return err
	}
	if err := writeCombinedPEM(filepath.Join(opts.outDir, name+".pem"), cliCertDER, cliKey, 0o600); err != nil {
		return err
	}

	return nil
}

func generateCA(validFor time.Duration) (*x509.Certificate, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "mtool-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}
	return cert, priv, nil
}

func generateLeafCert(
	caCert *x509.Certificate,
	caKey ed25519.PrivateKey,
	commonName string,
	hosts []string,
	validFor time.Duration,
	isServer bool,
) ([]byte, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now,
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		for _, h := range hosts {
			if ip := net.ParseIP(h); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			} else {
				tmpl.DNSNames = append(tmpl.DNSNames, h)
			}
		}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create leaf cert: %w", err)
	}
	return der, priv, nil
}

func splitHosts(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	for _, h := range strings.Split(raw, ",") {
		add(h)
	}
	add("localhost")
	add("127.0.0.1")
	return out
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n, nil
}

func writeCertPEM(path string, der []byte, perm os.FileMode) error {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return os.WriteFile(path, b, perm)
}

func writeKeyPEM(path string, key ed25519.PrivateKey, perm os.FileMode) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return os.WriteFile(path, b, perm)
}

func writeCombinedPEM(path string, certDER []byte, key ed25519.PrivateKey, perm os.FileMode) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	combined := append(certPEM, keyPEM...)
	return os.WriteFile(path, combined, perm)
}

func loadX509KeyPair(certPath, keyPath string) (tls.Certificate, error) {
	if keyPath == "" {
		pemBytes, err := os.ReadFile(certPath)
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.X509KeyPair(pemBytes, pemBytes)
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

func loadCertAndKey(certPath, keyPath string) (*x509.Certificate, ed25519.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("invalid PEM certificate: %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return nil, nil, fmt.Errorf("invalid PEM private key: %s", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kblock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	edKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("expected Ed25519 private key in %s", keyPath)
	}
	return cert, edKey, nil
}

func loadCertPool(caPath string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid certificates found in %s", caPath)
	}
	return pool, nil
}

func newServerTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	clientCAs, err := loadCertPool(caPath)
	if err != nil {
		return nil, err
	}
	cert, err := loadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

func newClientTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	rootCAs, err := loadCertPool(caPath)
	if err != nil {
		return nil, err
	}
	cert, err := loadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load client key pair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      rootCAs,
		Certificates: []tls.Certificate{cert},
	}, nil
}
