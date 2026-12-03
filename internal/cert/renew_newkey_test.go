package cert_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/cert"
	"github.com/krakenkey/cli/internal/csr"
	"github.com/krakenkey/cli/internal/output"
)

// rotationAPI is a fake KrakenKey API for `cert renew --new-key`. It keeps
// one certificate (ID 42) and issues real certificates from a test CA, so
// the CLI's key checks run against real key material.
type rotationAPI struct {
	t      *testing.T
	mu     sync.Mutex
	caCert *x509.Certificate
	caKey  crypto.Signer
	caPem  string

	cert api.TlsCert
	// renewMode decides how POST /renew answers: "ok", "queued",
	// "conflict", "bad_request", "not_due", "in_progress", "hangup".
	renewMode string
	// outcome decides how a started renewal ends: "issued",
	// "renewal_failed", "failed", or "stuck" (never finishes).
	outcome string
	// inProgressKey is the key the renewal already running uses
	// (renewMode "in_progress").
	inProgressKey crypto.Signer
	// pollsLeft is how many GETs report the renewal as still running.
	pollsLeft  int
	renewCSR   string // CSR the renewal runs with
	prevCSR    string
	renewCalls int
	gotCSRs    []string
	chainFails bool
}

func newRotationAPI(t *testing.T, oldKey crypto.Signer) *rotationAPI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	a := &rotationAPI{
		t:         t,
		caCert:    caCert,
		caKey:     caKey,
		caPem:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		renewMode: "ok",
		outcome:   "issued",
		pollsLeft: 1,
	}
	oldCSR := csrFor(t, oldKey, "renew.example.com", "www.renew.example.com")
	a.cert = api.TlsCert{
		ID:       42,
		Status:   api.CertStatusIssued,
		RawCsr:   oldCSR,
		CrtPem:   a.issue(oldKey.Public(), "renew.example.com", "www.renew.example.com"),
		ChainPem: a.caPem,
		ParsedCsr: &api.ParsedCsr{
			Subject: []api.CsrSubjectField{{Name: "commonName", Value: "renew.example.com"}},
		},
	}
	return a
}

func csrFor(t *testing.T, key crypto.Signer, cn string, sans ...string) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: append([]string{cn}, sans...),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (a *rotationAPI) issue(pub crypto.PublicKey, names ...string) string {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, pub, a.caKey)
	if err != nil {
		a.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (a *rotationAPI) server() *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(a.handle))
	a.t.Cleanup(srv.Close)
	return srv
}

func (a *rotationAPI) handle(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/certs/tls/42":
		a.advance()
		json.NewEncoder(w).Encode(a.cert)
	case r.Method == http.MethodGet && r.URL.Path == "/certs/tls/42/chain":
		if a.chainFails {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"statusCode":500,"message":"chain unavailable"}`))
			return
		}
		json.NewEncoder(w).Encode(api.TlsCertChainInfo{FullChainPem: a.cert.CrtPem + a.cert.ChainPem})
	case r.Method == http.MethodPost && r.URL.Path == "/certs/tls/42/renew":
		a.renewCalls++
		var body struct {
			CsrPem string `json:"csrPem"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		a.gotCSRs = append(a.gotCSRs, body.CsrPem)
		a.renew(w, r, body.CsrPem)
	default:
		http.NotFound(w, r)
	}
}

func (a *rotationAPI) renew(w http.ResponseWriter, r *http.Request, csrPem string) {
	skipped, notSkipped := true, false
	switch a.renewMode {
	case "conflict":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"statusCode":409,"message":"A renewal of this certificate is already in progress"}`))
		return
	case "bad_request":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"statusCode":400,"message":"CSR names must match the certificate"}`))
		return
	case "not_due":
		json.NewEncoder(w).Encode(api.RenewResponse{ID: 42, Status: "issued", Skipped: &skipped, Reason: api.RenewSkipNotDue, RenewalWindowDays: 30})
		return
	case "in_progress":
		a.cert.Status = api.CertStatusRenewing
		a.renewCSR = a.cert.RawCsr
		a.pendingInProgress()
		json.NewEncoder(w).Encode(api.RenewResponse{ID: 42, Status: "renewing", Skipped: &skipped, Reason: api.RenewSkipInProgress, Queued: &notSkipped})
		return
	case "hangup":
		// Accept the renewal, then drop the connection before answering.
		a.start(csrPem)
		hj, _ := w.(http.Hijacker)
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
		return
	}
	a.start(csrPem)
	queued := a.renewMode == "queued"
	if queued {
		w.WriteHeader(http.StatusAccepted)
	}
	json.NewEncoder(w).Encode(api.RenewResponse{ID: 42, Status: "renewing", Skipped: &notSkipped, Queued: &queued})
}

func (a *rotationAPI) start(csrPem string) {
	a.prevCSR = a.cert.RawCsr
	if csrPem != "" {
		a.cert.RawCsr = csrPem
	}
	a.renewCSR = a.cert.RawCsr
	a.cert.Status = api.CertStatusRenewing
	a.cert.RenewalFailedAt = nil
	a.cert.FailureReason = ""
}

// pendingInProgress makes the renewal already running issue for
// inProgressKey.
func (a *rotationAPI) pendingInProgress() {
	if a.inProgressKey != nil {
		a.renewCSR = csrFor(a.t, a.inProgressKey, "renew.example.com", "www.renew.example.com")
	}
}

// advance finishes a running renewal once pollsLeft GETs have seen it.
func (a *rotationAPI) advance() {
	if a.cert.Status != api.CertStatusRenewing || a.outcome == "stuck" {
		return
	}
	if a.pollsLeft > 0 {
		a.pollsLeft--
		return
	}
	switch a.outcome {
	case "issued":
		block, _ := pem.Decode([]byte(a.renewCSR))
		req, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			a.t.Errorf("renewal CSR: %v", err)
			return
		}
		a.cert.CrtPem = a.issue(req.PublicKey, req.DNSNames...)
		a.cert.Status = api.CertStatusIssued
	case "renewal_failed":
		now := time.Now()
		a.cert.Status = api.CertStatusIssued
		a.cert.RenewalFailedAt = &now
		a.cert.FailureReason = "CAA record prevents issuance"
		a.cert.RawCsr = a.prevCSR // the API restores the old CSR
	case "failed":
		a.cert.Status = api.CertStatusFailed
		a.cert.CrtPem = ""
		a.cert.FailureReason = "certificate expired before renewal"
	}
}

func (a *rotationAPI) set(f func(a *rotationAPI)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

// rotationFiles is the set of files a --new-key renewal works with.
type rotationFiles struct {
	dir, key, csr, crt, chain, fullchain string
}

func newRotationFiles(t *testing.T, oldKey crypto.Signer, a *rotationAPI) rotationFiles {
	t.Helper()
	dir := t.TempDir()
	f := rotationFiles{
		dir:       dir,
		key:       filepath.Join(dir, "site.key"),
		csr:       filepath.Join(dir, "site.csr"),
		crt:       filepath.Join(dir, "site.crt"),
		chain:     filepath.Join(dir, "site.chain.crt"),
		fullchain: filepath.Join(dir, "site.fullchain.crt"),
	}
	der, err := x509.MarshalPKCS8PrivateKey(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f.key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), 0o600)
	mustWrite(t, f.crt, a.cert.CrtPem, 0o644)
	mustWrite(t, f.chain, a.cert.ChainPem, 0o644)
	mustWrite(t, f.fullchain, a.cert.CrtPem+a.cert.ChainPem, 0o644)
	return f
}

func (f rotationFiles) opts() cert.RenewOptions {
	return cert.RenewOptions{
		NewKey:       true,
		KeyOut:       f.key,
		CSROut:       f.csr,
		Out:          f.crt,
		ChainOut:     f.chain,
		FullchainOut: f.fullchain,
		Wait:         true,
		PollInterval: 5 * time.Millisecond,
		PollTimeout:  2 * time.Second,
	}
}

func (f rotationFiles) snapshot(t *testing.T) map[string]string {
	t.Helper()
	snap := map[string]string{}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		snap[e.Name()] = mustReadFile(t, filepath.Join(f.dir, e.Name()))
	}
	return snap
}

func jsonPrinter() (*output.Printer, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return output.NewWithWriters("json", true, out, &bytes.Buffer{}), out
}

func mustWrite(t *testing.T, path, data string, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), perm); err != nil {
		t.Fatal(err)
	}
}

func mustKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func parseKeyFile(t *testing.T, path string) crypto.Signer {
	t.Helper()
	block, _ := pem.Decode([]byte(mustReadFile(t, path)))
	if block == nil {
		t.Fatalf("%s: no PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return k.(crypto.Signer)
}

func certKey(t *testing.T, pemData string) crypto.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemData))
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.PublicKey
}

func sameKey(a, b crypto.PublicKey) bool {
	return a.(interface{ Equal(crypto.PublicKey) bool }).Equal(b)
}

func assertUnchanged(t *testing.T, f rotationFiles, before map[string]string) {
	t.Helper()
	after := f.snapshot(t)
	if len(after) != len(before) {
		var names []string
		for n := range after {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Errorf("files = %v, want the %d files from before", names, len(before))
	}
	for name, content := range before {
		if after[name] != content {
			t.Errorf("%s changed", name)
		}
	}
}

func TestRenewNewKey_InstallsKeyAndCertificate(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	printer, out, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}

	// The request carried a CSR for the same names with a new P-384 key
	if len(a.gotCSRs) != 1 || a.gotCSRs[0] == "" {
		t.Fatalf("renew requests = %d (csrPem %v), want one with a CSR", len(a.gotCSRs), a.gotCSRs)
	}
	block, _ := pem.Decode([]byte(a.gotCSRs[0]))
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if req.Subject.CommonName != "renew.example.com" {
		t.Errorf("CSR CN = %q", req.Subject.CommonName)
	}
	names := append([]string{}, req.DNSNames...)
	sort.Strings(names)
	if strings.Join(names, ",") != "renew.example.com,www.renew.example.com" {
		t.Errorf("CSR DNS names = %v, want the certificate's names", names)
	}
	if pub, ok := req.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Errorf("CSR key = %T, want ECDSA P-384 (the default)", req.PublicKey)
	}

	newKey := parseKeyFile(t, f.key)
	if sameKey(newKey.Public(), oldKey.Public()) {
		t.Fatal("key file still holds the old key")
	}
	if !sameKey(newKey.Public(), req.PublicKey) {
		t.Error("installed key is not the key of the CSR that was sent")
	}
	info, _ := os.Stat(f.key)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key permissions = %o, want 0600", perm)
	}
	crt := mustReadFile(t, f.crt)
	if !sameKey(certKey(t, crt), newKey.Public()) {
		t.Error("certificate on disk does not use the installed key")
	}
	if got := mustReadFile(t, f.fullchain); got != crt+a.caPem {
		t.Error("full chain is not the renewed leaf plus intermediates")
	}
	if got := mustReadFile(t, f.chain); got != a.caPem {
		t.Error("chain file is not the intermediates")
	}
	if got := mustReadFile(t, f.csr); got != a.gotCSRs[0] {
		t.Error("CSR file is not the CSR that was sent")
	}
	if _, err := os.Stat(f.key + ".pending"); !os.IsNotExist(err) {
		t.Errorf("pending key left behind (stat err %v)", err)
	}
	entries, _ := os.ReadDir(f.dir)
	if len(entries) != 5 {
		t.Errorf("directory has %d files, want 5 (no temporary files left)", len(entries))
	}
	if !strings.Contains(out.String(), "renewed with a new ECDSA P-384 key") {
		t.Errorf("output = %q", out.String())
	}
}

func TestRenewNewKey_RSA3072(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	opts := f.opts()
	opts.KeyType = csr.KeyTypeRSA3072
	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	k, ok := parseKeyFile(t, f.key).(*rsa.PrivateKey)
	if !ok || k.N.BitLen() != 3072 {
		t.Fatalf("installed key = %T, want RSA 3072", parseKeyFile(t, f.key))
	}
	if !sameKey(certKey(t, mustReadFile(t, f.crt)), k.Public()) {
		t.Error("certificate does not use the RSA key")
	}
}

func TestRenewNewKey_RequiresWait(t *testing.T) {
	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient("http://127.0.0.1:1"), printer, 42, cert.RenewOptions{NewKey: true})
	if err == nil || !strings.Contains(err.Error(), "--new-key needs --wait") {
		t.Fatalf("err = %v, want --new-key needs --wait", err)
	}
}

func TestRenewNewKey_RefusedRequestsDiscardTheNewKey(t *testing.T) {
	for _, mode := range []string{"conflict", "bad_request"} {
		t.Run(mode, func(t *testing.T) {
			oldKey := mustKey(t)
			a := newRotationAPI(t, oldKey)
			a.renewMode = mode
			srv := a.server()
			f := newRotationFiles(t, oldKey, a)
			before := f.snapshot(t)

			printer, _, _ := newPrinter()
			err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), "The new key was discarded") {
				t.Errorf("err = %q", err)
			}
			assertUnchanged(t, f, before)
		})
	}
}

func TestRenewNewKey_IfDueNotDue(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.renewMode = "not_due"
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)
	before := f.snapshot(t)

	opts := f.opts()
	opts.IfDue = true
	printer, out, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	if !strings.Contains(out.String(), "not due for renewal") || !strings.Contains(out.String(), "The new key was discarded") {
		t.Errorf("output = %q", out.String())
	}
	assertUnchanged(t, f, before)
}

func TestRenewNewKey_RenewalFailedKeepsOldKey(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.outcome = "renewal_failed"
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)
	before := f.snapshot(t)

	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
	if err == nil {
		t.Fatal("expected an error for a failed renewal")
	}
	for _, want := range []string{"CAA record prevents issuance", "current certificate is still in place", "The new key was discarded"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want %q", err, want)
		}
	}
	assertUnchanged(t, f, before)
}

func TestRenewNewKey_FailedKeepsPendingKeyForRetry(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.outcome = "failed"
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
	if err == nil || !strings.Contains(err.Error(), "krakenkey cert retry 42") {
		t.Fatalf("err = %v, want instructions to retry", err)
	}
	pending := parseKeyFile(t, f.key+".pending")
	if !sameKey(parseKeyFile(t, f.key).Public(), oldKey.Public()) {
		t.Error("key file changed")
	}

	// A second run while the certificate is still failed says the same and
	// keeps the key.
	err = cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
	if err == nil || !strings.Contains(err.Error(), "krakenkey cert retry 42") {
		t.Fatalf("second run err = %v", err)
	}
	if a.renewCalls != 1 {
		t.Errorf("renew calls = %d, want 1", a.renewCalls)
	}

	// After `cert retry`, the same command waits and installs the key.
	a.set(func(a *rotationAPI) {
		a.cert.Status = api.CertStatusRenewing
		a.renewCSR = a.cert.RawCsr
		a.outcome = "issued"
		a.pollsLeft = 1
	})
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("run after retry: %v", err)
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), pending.Public()) {
		t.Error("key file is not the kept new key")
	}
	if !sameKey(certKey(t, mustReadFile(t, f.crt)), pending.Public()) {
		t.Error("certificate does not use the new key")
	}
}

func TestRenewNewKey_TimeoutKeepsPendingKeyAndRerunFinishes(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.renewMode = "queued"
	a.outcome = "stuck"
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)
	before := f.snapshot(t)

	opts := f.opts()
	opts.PollTimeout = 50 * time.Millisecond
	printer, out, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts)
	if err == nil || !strings.Contains(err.Error(), "run the same command again to finish") {
		t.Fatalf("err = %v, want a timeout that keeps the key", err)
	}
	if !strings.Contains(out.String(), "waits for a free slot") {
		t.Errorf("output = %q, want the queued note", out.String())
	}
	pending := parseKeyFile(t, f.key+".pending")
	info, _ := os.Stat(f.key + ".pending")
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("pending key permissions = %o, want 0600", perm)
	}
	for name, content := range before {
		if got := mustReadFile(t, filepath.Join(f.dir, name)); got != content {
			t.Errorf("%s changed while the renewal was still running", name)
		}
	}

	// Rerun while it is still running: waits for it without a new request.
	a.set(func(a *rotationAPI) { a.outcome = "issued"; a.pollsLeft = 1 })
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if a.renewCalls != 1 {
		t.Errorf("renew calls = %d, want 1 (the rerun must not start another renewal)", a.renewCalls)
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), pending.Public()) {
		t.Error("key file is not the pending key")
	}
	if !sameKey(certKey(t, mustReadFile(t, f.crt)), pending.Public()) {
		t.Error("certificate does not use the installed key")
	}
	if _, err := os.Stat(f.key + ".pending"); !os.IsNotExist(err) {
		t.Error("pending key left behind")
	}
}

func TestRenewNewKey_LostAnswerKeepsPendingKey(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.renewMode = "hangup"
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
	if err == nil || !strings.Contains(err.Error(), "not known whether KrakenKey accepted the renewal") {
		t.Fatalf("err = %v", err)
	}
	pending := parseKeyFile(t, f.key+".pending")

	// The renewal went ahead; the rerun installs it.
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), pending.Public()) {
		t.Error("key file is not the pending key")
	}
}

func TestRenewNewKey_ChainFailureInstallsNothing(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	a.chainFails = true
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)
	before := f.snapshot(t)

	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts())
	if err == nil || !strings.Contains(err.Error(), "Nothing was installed") {
		t.Fatalf("err = %v", err)
	}
	for name, content := range before {
		if got := mustReadFile(t, filepath.Join(f.dir, name)); got != content {
			t.Errorf("%s changed", name)
		}
	}
	pending := parseKeyFile(t, f.key+".pending")

	// Once the chain is back, the rerun installs without renewing again.
	a.set(func(a *rotationAPI) { a.chainFails = false })
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if a.renewCalls != 1 {
		t.Errorf("renew calls = %d, want 1", a.renewCalls)
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), pending.Public()) {
		t.Error("key file is not the pending key")
	}
}

func TestRenewNewKey_StalePendingKeyIsReplaced(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	stale := mustKey(t)
	der, _ := x509.MarshalPKCS8PrivateKey(stale)
	mustWrite(t, f.key+".pending", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), 0o600)

	printer, _, errOut := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	if !strings.Contains(errOut.String(), "does not use it") {
		t.Errorf("stderr = %q, want a note about the stale key", errOut.String())
	}
	installed := parseKeyFile(t, f.key)
	if sameKey(installed.Public(), stale.Public()) || sameKey(installed.Public(), oldKey.Public()) {
		t.Error("installed key should be a freshly generated one")
	}
}

func TestRenewNewKey_StoredCSRIsRenewedAgainAndKept(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	// An earlier run left its key, and KrakenKey holds that key's CSR but
	// still has the old certificate.
	earlier := mustKey(t)
	der, _ := x509.MarshalPKCS8PrivateKey(earlier)
	mustWrite(t, f.key+".pending", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), 0o600)
	earlierCSR := csrFor(t, earlier, "renew.example.com", "www.renew.example.com")
	a.cert.RawCsr = earlierCSR

	// Not due: the key is kept, because KrakenKey's next renewal uses its CSR.
	a.renewMode = "not_due"
	opts := f.opts()
	opts.IfDue = true
	printer, out, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	if a.gotCSRs[0] != earlierCSR {
		t.Error("the renewal did not reuse the stored CSR of the pending key")
	}
	if _, err := os.Stat(f.key + ".pending"); err != nil {
		t.Fatalf("pending key removed although KrakenKey holds its CSR: %v", err)
	}
	if !strings.Contains(out.String(), "stays at") {
		t.Errorf("output = %q", out.String())
	}

	// Due: renewed with it and installed.
	a.set(func(a *rotationAPI) { a.renewMode = "ok" })
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), earlier.Public()) {
		t.Error("key file is not the earlier pending key")
	}
}

func TestRenewNewKey_IfDueInProgressKeepsCurrentKey(t *testing.T) {
	t.Run("same key", func(t *testing.T) {
		oldKey := mustKey(t)
		a := newRotationAPI(t, oldKey)
		a.renewMode = "in_progress"
		srv := a.server()
		f := newRotationFiles(t, oldKey, a)
		oldCrt := mustReadFile(t, f.crt)

		opts := f.opts()
		opts.IfDue = true
		printer, out, _ := newPrinter()
		if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
			t.Fatalf("RunRenew: %v", err)
		}
		if !sameKey(parseKeyFile(t, f.key).Public(), oldKey.Public()) {
			t.Error("key file changed")
		}
		crt := mustReadFile(t, f.crt)
		if crt == oldCrt || !sameKey(certKey(t, crt), oldKey.Public()) {
			t.Error("the renewed certificate for the current key was not saved")
		}
		if _, err := os.Stat(f.key + ".pending"); !os.IsNotExist(err) {
			t.Error("pending key left behind")
		}
		if _, err := os.Stat(f.csr); !os.IsNotExist(err) {
			t.Error("CSR written although the key did not change")
		}
		if !strings.Contains(out.String(), "run the command again to move it to a new key") {
			t.Errorf("output = %q", out.String())
		}
	})

	t.Run("other key", func(t *testing.T) {
		oldKey := mustKey(t)
		a := newRotationAPI(t, oldKey)
		a.renewMode = "in_progress"
		a.inProgressKey = mustKey(t)
		srv := a.server()
		f := newRotationFiles(t, oldKey, a)
		before := f.snapshot(t)

		opts := f.opts()
		opts.IfDue = true
		printer, _, _ := newPrinter()
		err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts)
		if err == nil || !strings.Contains(err.Error(), "different key") {
			t.Fatalf("err = %v, want a key mismatch", err)
		}
		assertUnchanged(t, f, before)
	})
}

func TestRenewNewKey_KeepsSymlinkedPaths(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	link := filepath.Join(f.dir, "live.key")
	if err := os.Symlink(f.key, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	opts := f.opts()
	opts.KeyOut = link

	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced (mode %v, err %v)", info.Mode(), err)
	}
	if sameKey(parseKeyFile(t, f.key).Public(), oldKey.Public()) {
		t.Error("the link target still holds the old key")
	}
	if !sameKey(certKey(t, mustReadFile(t, f.crt)), parseKeyFile(t, link).Public()) {
		t.Error("certificate does not use the key behind the link")
	}
}

func TestRenewNewKey_JSONOutputsCertificate(t *testing.T) {
	oldKey := mustKey(t)
	a := newRotationAPI(t, oldKey)
	srv := a.server()
	f := newRotationFiles(t, oldKey, a)

	printer, out := jsonPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	var got api.TlsCert
	if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s", err, out.String())
	}
	if got.ID != 42 || got.Status != "issued" {
		t.Errorf("JSON = %+v", got)
	}
}
