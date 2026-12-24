package cert_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/cert"
)

// issueServer adds POST /certs/tls to the rotation API: status answers the
// request (0: accept it, then drop the connection).
func issueServer(t *testing.T, a *rotationAPI, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/certs/tls" {
			a.handle(w, r)
			return
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if status >= 400 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"message":"Monthly certificate limit reached"}`))
			return
		}
		a.set(func(a *rotationAPI) { a.start(body["csrPem"]) })
		if status == 0 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		json.NewEncoder(w).Encode(api.CertResponse{ID: 42, Status: "pending"})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f rotationFiles) issueOpts() cert.IssueOptions {
	return cert.IssueOptions{
		Domain: "renew.example.com", SANs: []string{"www.renew.example.com"},
		KeyOut: f.key, CSROut: f.csr, Out: f.crt, ChainOut: f.chain, FullchainOut: f.fullchain,
		Wait: true, PollInterval: 5 * time.Millisecond, PollTimeout: 2 * time.Second,
	}
}

func issueSetup(t *testing.T) (*rotationAPI, rotationFiles) {
	key := mustKey(t)
	a := newRotationAPI(t, key)
	return a, newRotationFiles(t, key, a)
}

func TestRunIssue_RefusedKeepsTheExistingKey(t *testing.T) {
	for _, wait := range []bool{true, false} {
		a, f := issueSetup(t)
		before := f.snapshot(t)
		srv := issueServer(t, a, http.StatusPaymentRequired)
		opts := f.issueOpts()
		opts.Wait = wait
		printer, _, _ := newPrinter()
		err := cert.RunIssue(context.Background(), newTestClient(srv.URL), printer, opts)
		if err == nil || !strings.Contains(err.Error(), "limit reached") || !strings.Contains(err.Error(), "was not changed") {
			t.Errorf("err = %v", err)
		}
		assertUnchanged(t, f, before)
	}
}

func TestRunIssue_ExistingKeyIsReplacedWithItsCertificate(t *testing.T) {
	a, f := issueSetup(t)
	old := mustReadFile(t, f.key)
	srv := issueServer(t, a, http.StatusCreated)
	printer, _, _ := newPrinter()
	if err := cert.RunIssue(context.Background(), newTestClient(srv.URL), printer, f.issueOpts()); err != nil {
		t.Fatalf("RunIssue: %v", err)
	}
	if mustReadFile(t, f.key) == old {
		t.Error("the new key was not installed")
	}
	if !sameKey(parseKeyFile(t, f.key).Public(), certKey(t, mustReadFile(t, f.fullchain))) {
		t.Error("key and certificate don't match")
	}
	f.assertCurrent(t, a)
	assertNoFile(t, f.key+".pending")
}

// Until the certificate is there, the old pair stays. The command the error
// names finishes the job.
func TestRunIssue_UnfinishedKeepsTheExistingKeyAndCanBeFinished(t *testing.T) {
	for _, tt := range []struct {
		name, outcome string
		status        int
	}{{"timeout", "stuck", http.StatusCreated}, {"lost answer", "issued", 0}, {"issuance failed", "failed", http.StatusCreated}} {
		t.Run(tt.name, func(t *testing.T) {
			a, f := issueSetup(t)
			before := f.snapshot(t)
			a.outcome = tt.outcome
			srv := issueServer(t, a, tt.status)
			opts := f.issueOpts()
			opts.PollTimeout = 60 * time.Millisecond
			printer, _, _ := newPrinter()
			err := cert.RunIssue(context.Background(), newTestClient(srv.URL), printer, opts)
			if err == nil || !strings.Contains(err.Error(), "--new-key --wait --key-out "+f.key) {
				t.Fatalf("err = %v, want the command that finishes", err)
			}
			pending := mustReadFile(t, f.key+".pending")
			after := f.snapshot(t)
			for name, data := range before {
				if after[name] != data {
					t.Errorf("%s changed", name)
				}
			}

			a.set(func(a *rotationAPI) {
				a.outcome = "issued"
				if a.cert.Status == api.CertStatusFailed { // `cert retry`
					a.cert.Status = api.CertStatusRenewing
				}
			})
			printer, _, _ = newPrinter()
			if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.opts()); err != nil {
				t.Fatalf("finishing: %v", err)
			}
			assertFileContent(t, f.key, pending)
			f.assertCurrent(t, a)
			if a.renewCalls != 0 {
				t.Errorf("renewed %d time(s), want none", a.renewCalls)
			}
		})
	}
}

func TestRunIssue_NoWaitKeepsThePreviousKey(t *testing.T) {
	a, f := issueSetup(t)
	first := mustReadFile(t, f.key)
	srv := issueServer(t, a, http.StatusCreated)
	opts := f.issueOpts()
	opts.Wait = false
	var second string
	for i := 0; i < 2; i++ {
		printer, _, errOut := newPrinter()
		if err := cert.RunIssue(context.Background(), newTestClient(srv.URL), printer, opts); err != nil {
			t.Fatalf("RunIssue: %v", err)
		}
		if !strings.Contains(errOut.String(), "previous private key was kept") {
			t.Errorf("stderr = %q", errOut.String())
		}
		if i == 0 {
			second = mustReadFile(t, f.key)
		}
	}
	assertFileContent(t, f.key+".bak", first)
	assertFileContent(t, f.key+".bak2", second)
	if k := mustReadFile(t, f.key); k == first || k == second {
		t.Error("the new key was not installed")
	}
	if info, err := os.Stat(f.key + ".bak"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("backup mode: %v, %v", info.Mode(), err)
	}
}

func TestRunIssue_KeepsAnEarlierPendingKey(t *testing.T) {
	a, f := issueSetup(t)
	mustWrite(t, f.key+".pending", "earlier", 0o600)
	srv := issueServer(t, a, http.StatusCreated)
	printer, _, _ := newPrinter()
	if err := cert.RunIssue(context.Background(), newTestClient(srv.URL), printer, f.issueOpts()); err != nil {
		t.Fatalf("RunIssue: %v", err)
	}
	assertFileContent(t, f.key+".pending.bak", "earlier")
	f.assertCurrent(t, a)
}
