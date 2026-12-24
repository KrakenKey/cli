//go:build !windows

package cert_test

import (
	"context"
	"os"
	"syscall"
	"testing"

	"github.com/krakenkey/cli/internal/cert"
)

// A web server may read its files through their group, so replacing a file
// keeps its owner and group.
func TestReplacedFilesKeepOwnerAndGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	a, f, _ := notDueSetup(t)
	if err := os.Chown(f.crt, 1234, 2345); err != nil {
		t.Skip(err)
	}
	srv := a.server()
	printer, _, _ := newPrinter()
	if err := cert.RunRenew(context.Background(), newTestClient(srv.URL), printer, 42, f.ifDueOpts()); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, f.crt, a.cert.CrtPem)
	info, err := os.Stat(f.crt)
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 2345 {
		t.Errorf("owner = %d:%d, want 1234:2345", st.Uid, st.Gid)
	}
}
