package cert_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/cert"
)

// notDueSetup is a certificate that KrakenKey renewed on its own (same key)
// after the files were written, and a renewal the API skips as not due.
func notDueSetup(t *testing.T) (*rotationAPI, rotationFiles, crypto.Signer) {
	t.Helper()
	key := mustKey(t)
	a := newRotationAPI(t, key)
	a.renewMode = "not_due"
	f := newRotationFiles(t, key, a)
	a.cert.CrtPem = a.issue(key.Public(), "renew.example.com", "www.renew.example.com")
	return a, f, key
}

// ifDueOpts are the options of the README's timer: no --new-key.
func (f rotationFiles) ifDueOpts() cert.RenewOptions {
	opts := f.opts()
	opts.NewKey, opts.KeyOut, opts.CSROut = false, "", ""
	opts.IfDue = true
	return opts
}

func (f rotationFiles) assertCurrent(t *testing.T, a *rotationAPI) {
	t.Helper()
	assertFileContent(t, f.crt, a.cert.CrtPem)
	assertFileContent(t, f.chain, a.cert.ChainPem)
	assertFileContent(t, f.fullchain, a.cert.CrtPem+a.cert.ChainPem)
}

func keyPem(t *testing.T, key crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestRunRenew_IfDue_NotDueUpdatesOutdatedFiles(t *testing.T) {
	for _, newKey := range []bool{false, true} {
		a, f, _ := notDueSetup(t)
		srv := a.server()
		keyBefore := mustReadFile(t, f.key)
		opts := f.ifDueOpts()
		if newKey {
			opts = f.opts()
			opts.IfDue = true
		}

		printer, out, _ := newPrinter()
		if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
			t.Fatalf("new key %v: RunRenew: %v", newKey, err)
		}
		f.assertCurrent(t, a)
		assertFileContent(t, f.key, keyBefore)
		assertNoFile(t, f.key+".pending")
		for _, want := range []string{"not due for renewal", "Updated the certificate files", f.fullchain} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("new key %v: output = %q, want %q", newKey, out.String(), want)
			}
		}

		// The next run finds nothing to do
		before := f.snapshot(t)
		printer, out, _ = newPrinter()
		if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
			t.Fatalf("second run: %v", err)
		}
		if !strings.Contains(out.String(), "already hold the current certificate") {
			t.Errorf("second run output = %q", out.String())
		}
		assertUnchanged(t, f, before)
	}
}

func TestRunRenew_IfDue_NotDueRepairsAndCreatesFiles(t *testing.T) {
	a, f, _ := notDueSetup(t)
	srv := a.server()
	mustWrite(t, f.crt, "", 0o644)                               // a full disk cut it off
	mustWrite(t, f.fullchain, a.cert.CrtPem+"-----BEGIN", 0o644) // leaf only
	if err := os.Remove(f.chain); err != nil {
		t.Fatal(err)
	}
	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.ifDueOpts()); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	f.assertCurrent(t, a)
}

// Default files are updated when they exist, but a run that is not due does
// not start leaving files in the working directory.
func TestRunRenew_IfDue_NotDueDefaultPaths(t *testing.T) {
	a, f, _ := notDueSetup(t)
	srv := a.server()
	stale := mustReadFile(t, f.crt)
	t.Chdir(t.TempDir())
	opts := cert.RenewOptions{IfDue: true, Wait: true, PollInterval: time.Millisecond, PollTimeout: time.Second}

	printer, out, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Errorf("wrote %d default file(s), want none", len(entries))
	}
	if !strings.Contains(out.String(), "No certificate files to check") {
		t.Errorf("output = %q", out.String())
	}

	mustWrite(t, "renew.example.com.crt", stale, 0o644)
	printer, _, _ = newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	assertFileContent(t, "renew.example.com.crt", a.cert.CrtPem)
	assertNoFile(t, "renew.example.com.fullchain.crt")
}

func TestRunRenew_IfDue_NotDueLeavesFilesThatMustNotBeReplaced(t *testing.T) {
	other := mustKey(t)
	tests := []struct {
		name    string
		prepare func(a *rotationAPI, f rotationFiles, key crypto.Signer)
		newKey  bool
		wantErr string // empty: exits 0
		wantOut string
	}{
		{"certificate for another key", func(a *rotationAPI, _ rotationFiles, _ crypto.Signer) {
			a.cert.CrtPem = a.issue(other.Public(), "renew.example.com")
		}, false, "another private key than the one in", ""},
		{"certificate for another key, with --new-key", func(a *rotationAPI, _ rotationFiles, _ crypto.Signer) {
			a.cert.CrtPem = a.issue(other.Public(), "renew.example.com")
		}, true, "without --if-due to renew with a new key", ""},
		{"certificate for another key, key not found", func(a *rotationAPI, f rotationFiles, _ crypto.Signer) {
			a.cert.CrtPem = a.issue(other.Public(), "renew.example.com")
			_ = os.Remove(f.key)
		}, false, "no matching key was found next to it", ""},
		{"file holds the key too", func(_ *rotationAPI, f rotationFiles, key crypto.Signer) {
			mustWrite(t, f.crt, mustReadFile(t, f.crt)+keyPem(t, key), 0o600)
		}, false, "also holds a private key", ""},
		{"unreadable certificate from the API", func(a *rotationAPI, _ rotationFiles, _ crypto.Signer) {
			a.cert.CrtPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
		}, false, "can't be read", ""},
		{"newer file", func(a *rotationAPI, f rotationFiles, key crypto.Signer) {
			mustWrite(t, f.crt, newerCert(t, key), 0o644)
		}, false, "", "is newer than the one KrakenKey has"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, f, key := notDueSetup(t)
			tt.prepare(a, f, key)
			before := f.snapshot(t)
			srv := a.server()
			opts := f.ifDueOpts()
			if tt.newKey {
				opts = f.opts()
				opts.IfDue = true
			}
			printer, _, errOut := newPrinter()
			err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("err = %v, want none", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			if !strings.Contains(errOut.String(), tt.wantOut) {
				t.Errorf("stderr = %q, want %q", errOut.String(), tt.wantOut)
			}
			assertUnchanged(t, f, before)
		})
	}
}

func newerCert(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), DNSNames: []string{"renew.example.com"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestRunRenew_IfDue_NotDueJSONListsSavedFiles(t *testing.T) {
	a, f, _ := notDueSetup(t)
	srv := a.server()
	printer, out := jsonPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.ifDueOpts()); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	var got struct {
		Skipped    bool     `json:"skipped"`
		Reason     string   `json:"reason"`
		SavedFiles []string `json:"savedFiles"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s", err, out.String())
	}
	if !got.Skipped || got.Reason != "not_due" || len(got.SavedFiles) != 2 { // the chain was current
		t.Errorf("got %+v", got)
	}
}

// A renewal that used a key this machine doesn't have must not replace a
// certificate that works.
func TestRunRenew_WaitKeepsFilesWhenTheKeyDiffers(t *testing.T) {
	key := mustKey(t)
	a := newRotationAPI(t, key)
	f := newRotationFiles(t, key, a)
	a.cert.RawCsr = csrFor(t, mustKey(t), "renew.example.com") // rotated elsewhere
	srv := a.server()
	before := f.snapshot(t)
	opts := f.ifDueOpts()
	printer, _, _ := newPrinter()
	err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts)
	if err == nil || !strings.Contains(err.Error(), "another private key") {
		t.Errorf("err = %v", err)
	}
	assertUnchanged(t, f, before)
}

func TestPollUntilDone_SurvivesTemporaryErrors(t *testing.T) {
	for _, status := range []int{0, 429, 502} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n++
			switch {
			case n == 2 && status == 0:
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
			case n == 2:
				w.WriteHeader(status)
			case n > 2:
				json.NewEncoder(w).Encode(api.TlsCert{ID: 1, Status: "issued"})
			default:
				json.NewEncoder(w).Encode(api.TlsCert{ID: 1, Status: "renewing"})
			}
		}))
		printer, _, _ := newPrinter()
		c, err := cert.PollUntilDone(context.Background(), newTestClient(srv.URL), printer, 1, 5*time.Millisecond, 2*time.Second)
		srv.Close()
		if err != nil || c.Status != "issued" {
			t.Errorf("status %d: cert = %v, err = %v", status, c, err)
		}
	}
}

func TestPollUntilDone_StopsOnFinalErrorAndNamesTheLastOne(t *testing.T) {
	n, status := 0, http.StatusUnauthorized
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message":"no luck"}`))
	}))
	defer srv.Close()
	printer, _, _ := newPrinter()
	if _, err := cert.PollUntilDone(context.Background(), newTestClient(srv.URL), printer, 1, 5*time.Millisecond, 2*time.Second); err == nil || n != 1 {
		t.Errorf("401: err = %v after %d polls, want an error after 1", err, n)
	}
	status = http.StatusBadGateway
	_, err := cert.PollUntilDone(context.Background(), newTestClient(srv.URL), printer, 1, 5*time.Millisecond, 60*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "no luck") {
		t.Errorf("502: err = %v", err)
	}
}

// The API's common name ends up in the default file names.
func TestDefaultPathsStayInTheWorkingDirectory(t *testing.T) {
	for _, cn := range []string{"../elsewhere/evil", "/etc/evil", `..\evil`, "..", ".hidden", "a\x00b", ""} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode(api.TlsCert{ID: 42, Status: "issued", CrtPem: "pem", ChainPem: "pem",
				ParsedCsr: &api.ParsedCsr{Subject: []api.CsrSubjectField{{Name: "commonName", Value: cn}}}})
		}))
		root := t.TempDir()
		work := filepath.Join(root, "work")
		for _, d := range []string{work, filepath.Join(root, "elsewhere")} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Chdir(work)
		printer, _, _ := newPrinter()
		if err := cert.RunDownload(context.Background(), newTestClient(srv.URL), printer, 42, "", ""); err != nil {
			t.Errorf("%q: %v", cn, err)
		}
		srv.Close()
		assertFileContent(t, "42.crt", "pem")
	}
}

func TestDefaultPathsKeepWildcardNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(api.TlsCert{ID: 42, Status: "issued", CrtPem: "pem",
			ParsedCsr: &api.ParsedCsr{Subject: []api.CsrSubjectField{{Name: "commonName", Value: "*.example.com"}}}})
	}))
	defer srv.Close()
	t.Chdir(t.TempDir())
	printer, _, _ := newPrinter()
	if err := cert.RunDownload(context.Background(), newTestClient(srv.URL), printer, 42, "", ""); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, "*.example.com.crt", "pem")
}

// Files are replaced by a rename: a reader, or a crash, never sees a file
// that is half written. A hard link to the old file shows the difference.
func TestCertificateFilesAreReplacedNotRewritten(t *testing.T) {
	key := mustKey(t)
	a := newRotationAPI(t, key)
	f := newRotationFiles(t, key, a)
	old := mustReadFile(t, f.crt)
	for _, p := range []string{f.crt, f.chain, f.fullchain} {
		if err := os.Link(p, p+".before"); err != nil {
			t.Skip(err)
		}
	}
	if err := os.Chmod(f.crt, 0o640); err != nil {
		t.Fatal(err)
	}
	srv := a.server()
	opts := f.ifDueOpts()
	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
		t.Fatalf("RunRenew: %v", err)
	}
	f.assertCurrent(t, a)
	assertFileContent(t, f.crt+".before", old)
	if info, _ := os.Stat(f.crt); info.Mode().Perm() != 0o640 && runtime.GOOS != "windows" {
		t.Errorf("mode = %o, want 0640 kept", info.Mode().Perm())
	}

	printer, _, _ = newPrinter()
	mustWrite(t, f.crt, "old", 0o644)
	_ = os.Remove(f.crt + ".before")
	if err := os.Link(f.crt, f.crt+".before"); err != nil {
		t.Fatal(err)
	}
	if err := cert.RunDownload(context.Background(), newTestClient(srv.URL), printer, 42, f.crt, ""); err != nil {
		t.Fatalf("RunDownload: %v", err)
	}
	assertFileContent(t, f.crt+".before", "old")
}

// If one of the requested files can't be written, none is replaced.
func TestRunRenew_WaitWritesAllRequestedFilesOrNone(t *testing.T) {
	key := mustKey(t)
	a := newRotationAPI(t, key)
	f := newRotationFiles(t, key, a)
	before := f.snapshot(t)
	srv := a.server()
	opts := f.ifDueOpts()
	opts.FullchainOut = filepath.Join(f.dir, "missing", "full.pem")
	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err == nil {
		t.Error("want an error")
	}
	assertUnchanged(t, f, before)
}

func TestRunRenew_SamePathForLeafAndFullchain(t *testing.T) {
	a, f, _ := notDueSetup(t)
	srv := a.server()
	opts := f.ifDueOpts()
	opts.FullchainOut = f.crt
	for _, mode := range []string{"not_due", "ok"} {
		a.set(func(a *rotationAPI) { a.renewMode = mode })
		printer, _, _ := newPrinter()
		if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, opts); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		assertFileContent(t, f.crt, a.cert.CrtPem+a.cert.ChainPem)
	}
}

func TestRunDownload_ToADevice(t *testing.T) {
	info, err := os.Lstat("/dev/null")
	if err != nil || info.Mode().IsRegular() {
		t.Skip("no /dev/null")
	}
	a := newRotationAPI(t, mustKey(t))
	srv := a.server()
	printer, _, _ := newPrinter()
	if err := cert.RunDownload(context.Background(), newTestClient(srv.URL), printer, 42, "/dev/null", ""); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat("/dev/null"); err != nil || info.Mode().IsRegular() {
		t.Fatal("/dev/null was replaced")
	}
}
