package cert

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/output"
)

// keyFiles are the private key files a certificate is checked against
// before it replaces one that uses another key.
type keyFiles struct {
	// named belong to the certificate files by name (example.key next to
	// example.crt), or were given with --key-out.
	named []string
	// likely are common key names in the same directory. They can confirm
	// that a certificate fits, but say nothing when they don't match.
	likely []string
}

// keyFilesFor returns where the private key for certificate files at paths
// may be.
func keyFilesFor(paths ...string) keyFiles {
	var k keyFiles
	seen := map[string]bool{}
	add := func(list *[]string, path string) {
		if !seen[path] {
			seen[path] = true
			*list = append(*list, path)
		}
	}
	for _, p := range paths {
		stem := strings.TrimSuffix(p, filepath.Ext(p))
		for _, suffix := range []string{".fullchain", ".chain"} {
			stem = strings.TrimSuffix(stem, suffix)
		}
		add(&k.named, stem+".key")
		dir := filepath.Dir(p)
		add(&k.likely, filepath.Join(dir, "privkey.pem"))
		add(&k.likely, filepath.Join(dir, "key.pem"))
		add(&k.likely, filepath.Join(dir, "..", "private", filepath.Base(stem)+".key"))
	}
	return k
}

// checkReplace returns an error when writing certificate c over the leaf
// certificate or full chain files at leafPaths, or the chain file at
// chainPath, would leave a server with files that don't work together:
//
//   - a file holds a private key as well, which would be lost;
//   - a file holds a certificate, and KrakenKey's can't be read;
//   - the certificate is for another private key than the one in place.
//
// Files that don't exist, or hold nothing readable, may be written.
func checkReplace(c *api.TlsCert, leafPaths []string, chainPath string, keys keyFiles) error {
	pub, pubErr := certPublicKey(c.CrtPem)
	otherKey := ""
	sameKey := false
	for _, path := range append(append([]string{}, leafPaths...), chainPath) {
		data := readRegular(path)
		if hasPrivateKey(data) {
			return fmt.Errorf("%s also holds a private key, which would be lost", path)
		}
		if path == chainPath {
			continue
		}
		old, err := certPublicKey(string(data))
		switch {
		case err != nil:
		case pubErr != nil:
			return fmt.Errorf("KrakenKey returned a certificate that can't be read: %w", pubErr)
		case samePublicKey(old, pub):
			sameKey = true
		default:
			otherKey = path
		}
	}
	if pubErr != nil || (sameKey && otherKey == "") {
		return nil
	}

	mismatch := ""
	for i, path := range append(append([]string{}, keys.named...), keys.likely...) {
		key, err := readPrivateKey(path)
		if err != nil {
			continue
		}
		if samePublicKey(key.Public(), pub) {
			return nil
		}
		if i < len(keys.named) && mismatch == "" {
			mismatch = path
		}
	}
	for _, path := range keys.named {
		if key, err := readPrivateKey(path + pendingKeySuffix); err == nil && samePublicKey(key.Public(), pub) {
			return fmt.Errorf("it uses the new private key in %s, which is not installed yet: run `krakenkey cert renew %d --new-key --wait --key-out %s` with the same output paths to install both",
				path+pendingKeySuffix, c.ID, path)
		}
	}
	switch {
	case mismatch != "":
		return fmt.Errorf("it is for another private key than the one in %s", mismatch)
	case otherKey != "":
		return fmt.Errorf("it is for another private key than the certificate in %s, and no matching key was found next to it", otherKey)
	}
	return nil
}

// saveRenewedCert is saveIssuedCert for a certificate whose files may
// already be in use: it checks first that the certificate fits the private
// key in place.
func saveRenewedCert(ctx context.Context, client *api.Client, printer *output.Printer, c *api.TlsCert, verb string, asked certOutputs) error {
	if c.Status != api.CertStatusIssued {
		return fmt.Errorf("certificate %d is %s; nothing was written", c.ID, c.Status)
	}
	base := fileBase(c)
	if c.CrtPem != "" {
		target := asked.withDefaults(base).resolved()
		leaves := []string{target.Out, target.FullchainOut}
		if err := checkReplace(c, leaves, target.ChainOut, keyFilesFor(leaves...)); err != nil {
			return fmt.Errorf("certificate %d was %s, but %w. Nothing was written; use `krakenkey cert download %d` to save it somewhere else", c.ID, verb, err, c.ID)
		}
	}
	return saveIssuedCert(ctx, client, printer, c, base, asked)
}

// skippedRenewal is the JSON output for a renewal that was not due: the
// API's answer, and the files brought up to date, if any.
type skippedRenewal struct {
	*api.RenewResponse
	SavedFiles []string `json:"savedFiles,omitempty"`
}

// updateFiles brings the certificate files up to date after the API said
// that no renewal is due. KrakenKey renews certificates on its own as well,
// and an earlier run may have stopped before its renewal finished, so "not
// due" does not mean that the files hold the current certificate.
//
// Files the user named (asked) are created when they don't exist; default
// files are only updated. Files are left alone when the certificate in them
// is newer than KrakenKey's. keys is nil to look for the private key next
// to the files.
func updateFiles(ctx context.Context, client *api.Client, printer *output.Printer, id int, asked certOutputs, keys *keyFiles) ([]string, error) {
	c, err := client.GetCert(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("could not check that the certificate files are current: %w", err)
	}
	if c.Status != api.CertStatusIssued || c.CrtPem == "" {
		printer.Warn("The certificate files were not checked: KrakenKey has no issued certificate for %d right now (status: %s)", id, c.Status)
		return nil, nil
	}
	want := pemCerts([]byte(c.CrtPem))
	if len(want) == 0 {
		return nil, fmt.Errorf("the certificate KrakenKey returned for %d can't be read, so the files were left as they are", id)
	}
	leaf := want[0]

	target := asked.withDefaults(fileBase(c)).resolved()
	wanted := func(path, asked string) bool {
		info, err := os.Lstat(path)
		if err != nil {
			return asked != ""
		}
		return info.Mode().IsRegular()
	}

	var files []installFile
	var leaves []string
	if wanted(target.Out, asked.Out) {
		files = append(files, certFile("Certificate", target.Out, c.CrtPem))
		leaves = append(leaves, target.Out)
	}
	if wanted(target.ChainOut, asked.ChainOut) {
		switch {
		case len(pemCerts([]byte(c.ChainPem))) > 0:
			files = append(files, certFile("Chain", target.ChainOut, c.ChainPem))
		case asked.ChainOut != "":
			return nil, errors.New("could not check that the certificate files are current: the API returned no intermediate chain")
		}
	}
	if wanted(target.FullchainOut, asked.FullchainOut) {
		chain, err := client.GetCertChain(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("could not check that the certificate files are current: the full chain could not be fetched: %w", err)
		}
		if full := pemCerts([]byte(chain.FullChainPem)); len(full) == 0 || !full[0].Equal(leaf) {
			return nil, errors.New("could not check that the certificate files are current: the full chain KrakenKey returned is not for its current certificate; run the command again")
		}
		files = append(files, certFile("Full chain", target.FullchainOut, chain.FullChainPem))
		leaves = append(leaves, target.FullchainOut)
	}
	if len(files) == 0 {
		printer.Info("No certificate files to check: %s does not exist, and no output path was given", target.Out)
		return nil, nil
	}

	for _, f := range files {
		// A file that exists but can't be read could hold anything.
		if _, err := os.ReadFile(f.path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("could not check that the certificate files are current: %w", err)
		}
	}
	for _, path := range leaves {
		if have := pemCerts(readRegular(path)); len(have) > 0 && have[0].NotBefore.After(leaf.NotBefore) {
			printer.Warn("The certificate in %s (valid from %s) is newer than the one KrakenKey has for %d (valid from %s), so the files were left as they are",
				path, have[0].NotBefore.Format("2006-01-02"), id, leaf.NotBefore.Format("2006-01-02"))
			return nil, nil
		}
	}

	var outdated []installFile
	for _, f := range files {
		if !startsWithCerts(readRegular(f.path), pemCerts(f.data)) {
			outdated = append(outdated, f)
		}
	}
	if len(outdated) == 0 {
		printer.Info("The certificate files already hold the current certificate")
		return nil, nil
	}

	if keys == nil {
		k := keyFilesFor(leaves...)
		keys = &k
	}
	if err := checkReplace(c, leaves, target.ChainOut, *keys); err != nil {
		return nil, fmt.Errorf("the certificate files are not current, but KrakenKey's certificate %d (expires %s) can't replace them: %w. Nothing was written",
			id, leaf.NotAfter.Format("2006-01-02"), err)
	}
	saved, err := installFiles(outdated)
	if err != nil {
		return nil, fmt.Errorf("the certificate files are not current: %w", err)
	}
	printSaved(printer, outdated)
	printer.Success("Updated the certificate files: they were missing or did not hold the current certificate (expires %s)", leaf.NotAfter.Format("2006-01-02"))
	return saved, nil
}

// readRegular returns the content of a regular file, or nil when there is
// none to read (missing, not readable, a device or a directory).
func readRegular(path string) []byte {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// pemCerts returns the certificates in data, up to the first one that can't
// be read. Other PEM blocks are skipped.
func pemCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return certs
		}
		certs = append(certs, c)
	}
}

// startsWithCerts reports whether the certificates in data begin with want.
// What follows, such as a root added by hand, does not matter.
func startsWithCerts(data []byte, want []*x509.Certificate) bool {
	have := pemCerts(data)
	if len(want) == 0 || len(have) < len(want) {
		return false
	}
	for i, c := range want {
		if !have[i].Equal(c) {
			return false
		}
	}
	return true
}

func hasPrivateKey(data []byte) bool {
	return bytes.Contains(data, []byte("PRIVATE KEY-----"))
}
