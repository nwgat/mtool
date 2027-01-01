package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidatePublicIP(t *testing.T) {
	bad := []string{
		"",
		"not-an-ip",
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"192.168.1.10",
		"172.16.0.5",
		"169.254.1.1",
		"0.0.0.0",
		"fe80::1",
	}
	for _, s := range bad {
		if _, err := validatePublicIP(s); err == nil {
			t.Errorf("validatePublicIP(%q) expected error, got nil", s)
		}
	}
	good := []string{
		"203.0.113.10",
		"198.51.100.42",
		"2001:db8::1",
	}
	for _, s := range good {
		if _, err := validatePublicIP(s); err != nil {
			t.Errorf("validatePublicIP(%q) unexpected error: %v", s, err)
		}
	}
}

func TestACMEIssueShortlivedIPCert(t *testing.T) {
	const testIP = "203.0.113.10"
	const testToken = "test-http01-token"

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mgr        *acmeManager
		chalKeyAut string
		issuedPEM  []byte
		gotProfile string
	)

	decodePayload := func(r *http.Request) []byte {
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			t.Fatalf("decode JWS: %v", err)
		}
		if env.Payload == "" {
			return nil
		}
		b, err := base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			t.Fatalf("decode JWS payload: %v", err)
		}
		return b
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /directory", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(acmeDirectory{
			NewNonce:   srv.URL + "/new-nonce",
			NewAccount: srv.URL + "/new-acct",
			NewOrder:   srv.URL + "/new-order",
		})
	})
	mux.HandleFunc("HEAD /new-nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /new-acct", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-2")
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"status":"valid"}`)
	})
	mux.HandleFunc("POST /new-order", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Profile     string `json:"profile"`
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		if err := json.Unmarshal(decodePayload(r), &req); err != nil {
			t.Fatalf("unmarshal order: %v", err)
		}
		gotProfile = req.Profile
		if len(req.Identifiers) != 1 || req.Identifiers[0].Type != "ip" || req.Identifiers[0].Value != testIP {
			t.Fatalf("unexpected identifiers: %+v", req.Identifiers)
		}
		w.Header().Set("Replay-Nonce", "nonce-3")
		w.Header().Set("Location", srv.URL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"authorizations": []string{srv.URL + "/authz/1"},
			"finalize":       srv.URL + "/order/1/finalize",
		})
	})
	authzValid := false
	mux.HandleFunc("POST /authz/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-4")
		status := "pending"
		if authzValid {
			status = "valid"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": status,
			"challenges": []map[string]string{
				{"type": "http-01", "url": srv.URL + "/chal/1", "token": testToken, "status": status},
			},
		})
	})
	mux.HandleFunc("POST /chal/1", func(w http.ResponseWriter, r *http.Request) {
		// Verify challenge handler serves the expected keyAuthorization.
		req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/"+testToken, nil)
		rec := httptest.NewRecorder()
		mgr.challengeHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("http-01 challenge returned %d", rec.Code)
		}
		chalKeyAut = rec.Body.String()
		if !strings.HasPrefix(chalKeyAut, testToken+".") {
			t.Fatalf("unexpected keyAuth: %q", chalKeyAut)
		}
		authzValid = true
		w.Header().Set("Replay-Nonce", "nonce-5")
		_, _ = io.WriteString(w, `{"status":"valid"}`)
	})
	mux.HandleFunc("POST /order/1/finalize", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CSR string `json:"csr"`
		}
		if err := json.Unmarshal(decodePayload(r), &req); err != nil {
			t.Fatalf("unmarshal finalize: %v", err)
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			t.Fatalf("decode csr: %v", err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatalf("parse csr: %v", err)
		}
		if len(csr.IPAddresses) != 1 || csr.IPAddresses[0].String() != testIP {
			t.Fatalf("CSR missing IP SAN %s: %v", testIP, csr.IPAddresses)
		}
		now := time.Now()
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(6 * 24 * time.Hour),
			IPAddresses:  csr.IPAddresses,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf: %v", err)
		}
		issuedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		w.Header().Set("Replay-Nonce", "nonce-6")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": srv.URL + "/cert/1",
		})
	})
	mux.HandleFunc("POST /cert/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Header().Set("Replay-Nonce", "nonce-7")
		_, _ = w.Write(issuedPEM)
	})

	srv = httptest.NewServer(mux)
	defer srv.Close()

	cacheDir := t.TempDir()
	mgr, err = newACMEManager(acmeOptions{
		ip:        testIP,
		cacheDir:  cacheDir,
		directory: srv.URL + "/directory",
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.pollDelay = 10 * time.Millisecond

	if err := mgr.ensureCert(context.Background()); err != nil {
		t.Fatalf("ensureCert: %v", err)
	}
	if gotProfile != acmeProfileShortlived {
		t.Fatalf("expected profile %q, got %q", acmeProfileShortlived, gotProfile)
	}
	cert, err := mgr.getCertificate(nil)
	if err != nil || cert == nil {
		t.Fatalf("getCertificate failed: %v", err)
	}
	if len(cert.Leaf.IPAddresses) != 1 || cert.Leaf.IPAddresses[0].String() != testIP {
		t.Fatalf("issued cert IP SAN mismatch: %v", cert.Leaf.IPAddresses)
	}

	// Verify cached cert is reloaded without re-issuing.
	mgr2, err := newACMEManager(acmeOptions{
		ip:        testIP,
		cacheDir:  cacheDir,
		directory: "http://127.0.0.1:1/unreachable",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.ensureCert(context.Background()); err != nil {
		t.Fatalf("expected cached cert reload, got error: %v", err)
	}
}
