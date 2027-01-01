package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	letsEncryptProdDir    = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStagingDir = "https://acme-staging-v02.api.letsencrypt.org/directory"
	defaultACMEDir        = ".mtool/acme"
	defaultACMEHTTPAddr   = ":80"
	acmeProfileShortlived = "shortlived"
)

type acmeOptions struct {
	ip        string
	httpAddr  string
	cacheDir  string
	staging   bool
	directory string // optional override (used in tests)
}

func validatePublicIP(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("Let's Encrypt cannot issue IP certificates for non-public address %s", addr)
	}
	return addr, nil
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p acmeProblem) Error() string {
	if p.Detail != "" {
		return fmt.Sprintf("acme error %s (%d): %s", p.Type, p.Status, p.Detail)
	}
	return fmt.Sprintf("acme error %s (%d)", p.Type, p.Status)
}

type acmeManager struct {
	opts      acmeOptions
	ip        netip.Addr
	httpCli   *http.Client
	dir       acmeDirectory
	acctKey   *ecdsa.PrivateKey
	acctURL   string
	nonceMu   sync.Mutex
	nonce     string
	certMu    sync.RWMutex
	cert      *tls.Certificate
	chalMu    sync.RWMutex
	chalResp  map[string]string
	certFile  string
	acctFile  string
	pollDelay time.Duration
}

func detectPublicIP() (netip.Addr, error) {
	// Ask the kernel routing table for the preferred outbound IPv4 source address (no packet sent).
	if conn, err := net.Dial("udp4", "1.1.1.1:80"); err == nil {
		if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if addr, err := validatePublicIP(udpAddr.IP.String()); err == nil {
				conn.Close()
				return addr, nil
			}
		}
		conn.Close()
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("list network interfaces: %w", err)
	}
	var ipv6Candidate netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, err := validatePublicIP(ipNet.IP.String())
			if err != nil {
				continue
			}
			if addr.Is4() {
				return addr, nil
			}
			if !ipv6Candidate.IsValid() {
				ipv6Candidate = addr
			}
		}
	}
	if ipv6Candidate.IsValid() {
		return ipv6Candidate, nil
	}
	return netip.Addr{}, errors.New("no public IP found on kernel network interfaces (pass --webui-acme-ip <public-ip> explicitly if behind NAT)")
}

func newACMEManager(opts acmeOptions) (*acmeManager, error) {
	var addr netip.Addr
	var err error
	if strings.EqualFold(strings.TrimSpace(opts.ip), "auto") {
		addr, err = detectPublicIP()
		if err != nil {
			return nil, err
		}
		log.Printf("acme: auto-detected public IP %s from kernel interfaces", addr)
	} else {
		addr, err = validatePublicIP(opts.ip)
		if err != nil {
			return nil, err
		}
	}
	if opts.httpAddr == "" {
		opts.httpAddr = defaultACMEHTTPAddr
	}
	if opts.cacheDir == "" {
		opts.cacheDir = defaultACMEDir
	}
	if opts.directory == "" {
		if opts.staging {
			opts.directory = letsEncryptStagingDir
		} else {
			opts.directory = letsEncryptProdDir
		}
	}
	if err := os.MkdirAll(opts.cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create acme cache dir: %w", err)
	}
	safeIP := strings.ReplaceAll(addr.String(), ":", "_")
	return &acmeManager{
		opts:      opts,
		ip:        addr,
		httpCli:   &http.Client{Timeout: 30 * time.Second},
		chalResp:  make(map[string]string),
		certFile:  filepath.Join(opts.cacheDir, safeIP+".pem"),
		acctFile:  filepath.Join(opts.cacheDir, "account.key"),
		pollDelay: 2 * time.Second,
	}, nil
}

func (m *acmeManager) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.certMu.RLock()
	defer m.certMu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("acme certificate not ready")
	}
	return m.cert, nil
}

func (m *acmeManager) challengeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/acme-challenge/{token}", func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("token")
		m.chalMu.RLock()
		keyAuth, ok := m.chalResp[token]
		m.chalMu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, keyAuth)
	})
	return mux
}

func (m *acmeManager) setChallenge(token, keyAuth string) {
	m.chalMu.Lock()
	m.chalResp[token] = keyAuth
	m.chalMu.Unlock()
}

func (m *acmeManager) clearChallenge(token string) {
	m.chalMu.Lock()
	delete(m.chalResp, token)
	m.chalMu.Unlock()
}

func (m *acmeManager) loadCachedCert() bool {
	data, err := os.ReadFile(m.certFile)
	if err != nil {
		return false
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil || len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false
	}
	cert.Leaf = leaf
	if !certHasEnoughLife(leaf, time.Now()) {
		return false
	}
	m.certMu.Lock()
	m.cert = &cert
	m.certMu.Unlock()
	log.Printf("acme: loaded cached IP cert for %s (expires %s)", m.ip, leaf.NotAfter.UTC().Format(time.RFC3339))
	return true
}

func certHasEnoughLife(leaf *x509.Certificate, now time.Time) bool {
	if now.After(leaf.NotAfter) {
		return false
	}
	total := leaf.NotAfter.Sub(leaf.NotBefore)
	remaining := leaf.NotAfter.Sub(now)
	if total <= 0 {
		return false
	}
	// Renew when less than 1/3 of lifetime remains (e.g. ~2 days left on a 6-day shortlived cert).
	return remaining > total/3
}

func (m *acmeManager) ensureCert(ctx context.Context) error {
	if m.loadCachedCert() {
		return nil
	}
	return m.issueCert(ctx)
}

func (m *acmeManager) runRenewalLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.certMu.RLock()
			var leaf *x509.Certificate
			if m.cert != nil {
				leaf = m.cert.Leaf
			}
			m.certMu.RUnlock()
			if leaf != nil && certHasEnoughLife(leaf, time.Now()) {
				continue
			}
			log.Printf("acme: renewing IP cert for %s", m.ip)
			if err := m.issueCert(ctx); err != nil {
				log.Printf("acme: renewal failed for %s: %v", m.ip, err)
			}
		}
	}
}

func (m *acmeManager) loadOrCreateAccountKey() error {
	if m.acctKey != nil {
		return nil
	}
	if data, err := os.ReadFile(m.acctFile); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				m.acctKey = key
				return nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(m.acctFile, pemBytes, 0o600); err != nil {
		return err
	}
	m.acctKey = key
	return nil
}

func (m *acmeManager) fetchDirectory(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.opts.directory, nil)
	if err != nil {
		return err
	}
	resp, err := m.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("acme directory HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(&m.dir)
}

func (m *acmeManager) getNonce(ctx context.Context) (string, error) {
	m.nonceMu.Lock()
	if m.nonce != "" {
		n := m.nonce
		m.nonce = ""
		m.nonceMu.Unlock()
		return n, nil
	}
	m.nonceMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, m.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("acme newNonce returned empty Replay-Nonce")
	}
	return n, nil
}

func (m *acmeManager) saveNonce(resp *http.Response) {
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		m.nonceMu.Lock()
		m.nonce = n
		m.nonceMu.Unlock()
	}
}

func ecJWK(pub *ecdsa.PublicKey) map[string]string {
	x := make([]byte, 32)
	y := make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
	}
}

func jwkThumbprint(pub *ecdsa.PublicKey) (string, error) {
	// RFC 7638 canonical lexicographic JSON order: crv, kty, x, y.
	jwk := ecJWK(pub)
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func signJWS(key *ecdsa.PrivateKey, url, nonce, kid string, payload any) ([]byte, error) {
	hdr := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   url,
	}
	if kid != "" {
		hdr["kid"] = kid
	} else {
		hdr["jwk"] = ecJWK(&key.PublicKey)
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	protected := base64.RawURLEncoding.EncodeToString(hdrJSON)

	var encodedPayload string
	if payload != nil {
		pJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		encodedPayload = base64.RawURLEncoding.EncodeToString(pJSON)
	}

	signingInput := protected + "." + encodedPayload
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	body := map[string]string{
		"protected": protected,
		"payload":   encodedPayload,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}
	return json.Marshal(body)
}

func (m *acmeManager) postJWS(ctx context.Context, url string, useJWK bool, payload any, out any) (*http.Response, error) {
	for attempt := 0; attempt < 3; attempt++ {
		nonce, err := m.getNonce(ctx)
		if err != nil {
			return nil, err
		}
		kid := m.acctURL
		if useJWK {
			kid = ""
		}
		body, err := signJWS(m.acctKey, url, nonce, kid, payload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := m.httpCli.Do(req)
		if err != nil {
			return nil, err
		}
		m.saveNonce(resp)

		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return nil, err
				}
			}
			return resp, nil
		}
		var prob acmeProblem
		if err := json.Unmarshal(data, &prob); err == nil && prob.Type != "" {
			if strings.HasSuffix(prob.Type, ":badNonce") && attempt < 2 {
				continue
			}
			if prob.Status == 0 {
				prob.Status = resp.StatusCode
			}
			return nil, prob
		}
		return nil, fmt.Errorf("acme HTTP %d from %s: %s", resp.StatusCode, url, strings.TrimSpace(string(data)))
	}
	return nil, errors.New("acme request failed after retries")
}

func (m *acmeManager) ensureAccount(ctx context.Context) error {
	if err := m.loadOrCreateAccountKey(); err != nil {
		return err
	}
	if m.acctURL != "" {
		return nil
	}
	resp, err := m.postJWS(ctx, m.dir.NewAccount, true, map[string]any{
		"termsOfServiceAgreed": true,
	}, nil)
	if err != nil {
		return fmt.Errorf("acme account: %w", err)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return errors.New("acme newAccount missing Location header")
	}
	m.acctURL = loc
	return nil
}

func (m *acmeManager) issueCert(ctx context.Context) error {
	if err := m.fetchDirectory(ctx); err != nil {
		return fmt.Errorf("fetch directory: %w", err)
	}
	if err := m.ensureAccount(ctx); err != nil {
		return err
	}

	// 1. Create order for IP identifier with shortlived profile.
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	orderResp, err := m.postJWS(ctx, m.dir.NewOrder, false, map[string]any{
		"identifiers": []map[string]string{
			{"type": "ip", "value": m.ip.String()},
		},
		"profile": acmeProfileShortlived,
	}, &order)
	if err != nil {
		return fmt.Errorf("create order: %w", err)
	}
	orderURL := orderResp.Header.Get("Location")

	// 2. Fulfill http-01 authorization challenge.
	thumb, err := jwkThumbprint(&m.acctKey.PublicKey)
	if err != nil {
		return err
	}
	for _, authURL := range order.Authorizations {
		var authz struct {
			Status     string `json:"status"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if _, err := m.postJWS(ctx, authURL, false, nil, &authz); err != nil {
			return fmt.Errorf("fetch authz: %w", err)
		}
		if authz.Status == "valid" {
			continue
		}
		var chalURL, token string
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				chalURL = c.URL
				token = c.Token
				break
			}
		}
		if chalURL == "" {
			return errors.New("acme authorization missing http-01 challenge")
		}
		keyAuth := token + "." + thumb
		m.setChallenge(token, keyAuth)
		defer m.clearChallenge(token)

		if _, err := m.postJWS(ctx, chalURL, false, map[string]any{}, nil); err != nil {
			return fmt.Errorf("trigger http-01 challenge: %w", err)
		}

		if err := m.pollStatus(ctx, authURL, &authz.Status, "valid"); err != nil {
			return fmt.Errorf("authorization failed: %w", err)
		}
	}

	// 3. Generate leaf ECDSA P-256 key and CSR with IP SAN.
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		IPAddresses: []net.IP{m.ip.AsSlice()},
	}, certKey)
	if err != nil {
		return err
	}
	if _, err := m.postJWS(ctx, order.Finalize, false, map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}, &order); err != nil {
		return fmt.Errorf("finalize order: %w", err)
	}

	// 4. Poll order until valid and certificate URL is ready.
	for attempt := 0; attempt < 30; attempt++ {
		if order.Status == "valid" && order.Certificate != "" {
			break
		}
		if order.Status == "invalid" {
			return errors.New("acme order became invalid")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.pollDelay):
		}
		if _, err := m.postJWS(ctx, orderURL, false, nil, &order); err != nil {
			return fmt.Errorf("poll order: %w", err)
		}
	}
	if order.Certificate == "" {
		return errors.New("acme order timed out waiting for certificate")
	}

	// 5. Download certificate chain via POST-as-GET.
	certResp, err := m.postJWSBytes(ctx, order.Certificate)
	if err != nil {
		return fmt.Errorf("download certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return err
	}
	pemBundle := append(certResp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	tlsCert, err := tls.X509KeyPair(pemBundle, pemBundle)
	if err != nil {
		return fmt.Errorf("parse issued certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return err
	}
	tlsCert.Leaf = leaf

	if err := os.WriteFile(m.certFile, pemBundle, 0o600); err != nil {
		return fmt.Errorf("save certificate: %w", err)
	}
	m.certMu.Lock()
	m.cert = &tlsCert
	m.certMu.Unlock()
	log.Printf("acme: issued Let's Encrypt shortlived IP cert for %s (expires %s)", m.ip, leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (m *acmeManager) postJWSBytes(ctx context.Context, url string) ([]byte, error) {
	nonce, err := m.getNonce(ctx)
	if err != nil {
		return nil, err
	}
	body, err := signJWS(m.acctKey, url, nonce, m.acctURL, nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := m.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	m.saveNonce(resp)
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("acme HTTP %d downloading cert: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (m *acmeManager) pollStatus(ctx context.Context, url string, _ *string, want string) error {
	for attempt := 0; attempt < 30; attempt++ {
		var res struct {
			Status string `json:"status"`
		}
		if _, err := m.postJWS(ctx, url, false, nil, &res); err != nil {
			return err
		}
		if res.Status == want {
			return nil
		}
		if res.Status == "invalid" {
			return errors.New("status became invalid")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.pollDelay):
		}
	}
	return fmt.Errorf("timed out waiting for status %q", want)
}

var _ crypto.Signer = (*ecdsa.PrivateKey)(nil)
