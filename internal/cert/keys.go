package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/csr"
)

// readPrivateKey reads a PEM private key from path. PKCS#8 ("PRIVATE KEY",
// what the CLI writes), SEC 1 ("EC PRIVATE KEY") and PKCS#1 ("RSA PRIVATE
// KEY") are accepted, so keys made by other tools can be checked too.
func readPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePrivateKey(data)
}

func parsePrivateKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no PEM private key found")
		}
		var (
			key any
			err error
		)
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		default:
			continue // e.g. EC PARAMETERS before the key
		}
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", strings.ToLower(block.Type), err)
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T", key)
		}
		return signer, nil
	}
}

// certPublicKey returns the public key of the first certificate in pemData.
func certPublicKey(pemData string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return c.PublicKey, nil
}

// parseCSR parses a PEM certificate request.
func parseCSR(pemData string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("no PEM certificate request found")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && b != nil && k.Equal(b)
}

// certUsesKey reports whether the leaf certificate in certPem was issued
// for key. A certificate that cannot be parsed does not match.
func certUsesKey(certPem string, key crypto.Signer) bool {
	pub, err := certPublicKey(certPem)
	return err == nil && samePublicKey(key.Public(), pub)
}

// csrUsesKey reports whether the CSR in csrPem was made for key.
func csrUsesKey(csrPem string, key crypto.Signer) bool {
	req, err := parseCSR(csrPem)
	return err == nil && samePublicKey(key.Public(), req.PublicKey)
}

// describeKey names a key for messages, e.g. "ECDSA P-384" or "RSA 3072".
func describeKey(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "new"
	}
}

// renewalNames returns the subject and SANs for a CSR that renews c with a
// new key. The API only accepts a renewal CSR whose names (CN and DNS SANs,
// case-insensitive) equal the certificate's, so they are taken from the
// stored CSR: parsed locally from rawCsr when the API sends it, else from
// the API's parsed copy, else (a certificate still waiting for its first
// CSR) from requestedNames. The other subject fields of the stored CSR are
// kept when it can be parsed.
func renewalNames(c *api.TlsCert) (csr.Subject, []string, error) {
	if c.RawCsr != "" {
		if req, err := parseCSR(c.RawCsr); err == nil {
			s := req.Subject
			subject := csr.Subject{
				CommonName:         s.CommonName,
				Organization:       first(s.Organization),
				OrganizationalUnit: first(s.OrganizationalUnit),
				Locality:           first(s.Locality),
				State:              first(s.Province),
				Country:            first(s.Country),
			}
			sans := append([]string{}, req.DNSNames...)
			for _, ip := range req.IPAddresses {
				sans = append(sans, ip.String())
			}
			if subject.CommonName != "" || len(sans) > 0 {
				return subject, sans, nil
			}
		}
	}

	if c.ParsedCsr != nil {
		var subject csr.Subject
		for _, field := range c.ParsedCsr.Subject {
			if (field.Name == "commonName" || field.Name == "CN") && subject.CommonName == "" {
				subject.CommonName = field.Value
			}
		}
		var sans []string
		for _, ext := range c.ParsedCsr.Extensions {
			for _, alt := range ext.AltNames {
				switch {
				case alt.Type == 2 && alt.Value != "":
					sans = append(sans, alt.Value)
				case alt.Type == 7 && net.ParseIP(alt.Value) != nil:
					sans = append(sans, alt.Value)
				}
			}
		}
		if subject.CommonName != "" || len(sans) > 0 {
			return subject, sans, nil
		}
	}

	if len(c.RequestedNames) > 0 {
		return csr.Subject{CommonName: c.RequestedNames[0]}, c.RequestedNames[1:], nil
	}
	return csr.Subject{}, nil, fmt.Errorf("certificate %d has no names to put in a new CSR (the API returned no CSR for it)", c.ID)
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// resolveTarget returns the file a write to path should replace: the target
// of a symlink, so that replacing the file keeps the link in place, else
// path itself.
func resolveTarget(path string) string {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return path
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}
	return target
}

// installFile is one file of a set that installFiles puts in place.
type installFile struct {
	label string      // for messages, e.g. "Certificate"
	path  string      // destination
	data  []byte      // content to write; ignored when from is set
	perm  os.FileMode // mode for a new file; an existing file keeps its mode unless forcePerm
	// forcePerm applies perm even when the destination already exists
	// (private keys are always 0600).
	forcePerm bool
	// from is an already written file (in the destination's directory) to
	// move into place instead of writing data.
	from string
	// inPlaceOK allows writing the existing destination directly when it
	// can't be replaced by a rename: it is not a regular file (/dev/stdout),
	// its directory is not writable, it is a mount point (a single file
	// mounted into a container), or its owner can't be kept.
	inPlaceOK bool
}

// installFiles writes every file to a temporary file next to its
// destination first, and only once all of them are written renames them
// over the destinations, so a failure while writing (a full disk, a crash)
// leaves every destination untouched and the renames (each one atomic)
// happen together. If a rename still fails, the error names the files
// already replaced. See installFile.inPlaceOK for the exception.
func installFiles(files []installFile) ([]string, error) {
	temps := make([]string, len(files))
	inPlace := make([]bool, len(files))
	cleanup := func() {
		for _, t := range temps {
			if t != "" {
				_ = os.Remove(t)
			}
		}
	}

	for i, f := range files {
		if f.from != "" {
			continue
		}
		info, statErr := os.Lstat(f.path)
		exists := statErr == nil
		if exists && f.inPlaceOK && !info.Mode().IsRegular() {
			inPlace[i] = true
			continue
		}
		perm := f.perm
		if exists && !f.forcePerm {
			perm = info.Mode().Perm()
		}
		if !exists {
			info = nil
		}
		tmp, err := writeTemp(f.path, f.data, perm, info, f.inPlaceOK)
		if err != nil {
			if exists && f.inPlaceOK && errors.Is(err, os.ErrPermission) {
				inPlace[i] = true
				continue
			}
			cleanup()
			return nil, fmt.Errorf("write %s: %w", strings.ToLower(f.label), err)
		}
		temps[i] = tmp
	}

	var installed []string
	for i, f := range files {
		src := temps[i]
		if f.from != "" {
			src = f.from
		}
		var err error
		if inPlace[i] {
			err = os.WriteFile(f.path, f.data, f.perm)
		} else if err = os.Rename(src, f.path); err != nil && f.inPlaceOK {
			if _, statErr := os.Stat(f.path); statErr == nil {
				err = os.WriteFile(f.path, f.data, f.perm)
			}
			if err == nil {
				_ = os.Remove(src)
			}
		}
		if err != nil {
			cleanup()
			if len(installed) == 0 {
				return nil, fmt.Errorf("install %s at %s: %w", strings.ToLower(f.label), f.path, err)
			}
			return installed, fmt.Errorf("install %s at %s: %w (already replaced: %s)",
				strings.ToLower(f.label), f.path, err, strings.Join(installed, ", "))
		}
		temps[i] = ""
		installed = append(installed, f.path)
	}
	return installed, nil
}

// saveFile writes one file through installFiles, following a symlink at
// path to the file it points to.
func saveFile(label, path string, data []byte) error {
	_, err := installFiles([]installFile{{label: label, path: resolveTarget(path), data: data, perm: 0o644, inPlaceOK: true}})
	return err
}

// writeTemp writes data to a new temporary file in the directory of path,
// with mode perm, and syncs it to disk. old describes the file it will
// replace (nil when there is none), whose owner and group it takes over;
// failing to is an error only with needOwner.
func writeTemp(path string, data []byte, perm os.FileMode, old os.FileInfo, needOwner bool) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if old != nil {
		if err := copyOwner(f, old); err != nil && needOwner {
			return fail(err)
		}
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// keepAside keeps the private key at path under a new name next to it
// (<path>.bak, <path>.bak2, ...), readable only by the owner, and returns
// that name. path itself stays until something is renamed over it.
func keepAside(path string) (string, error) {
	for i := 1; ; i++ {
		bak := path + ".bak"
		if i > 1 {
			bak += strconv.Itoa(i)
		}
		err := os.Link(path, bak)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			// No hard links here: copy instead.
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return "", readErr
			}
			if err = writeNewPrivateKey(bak, data); errors.Is(err, os.ErrExist) {
				continue
			}
			return bak, err
		}
		return bak, nil
	}
}

// writeNewPrivateKey writes a private key to path, which must not exist
// yet, readable only by the owner, and syncs it to disk.
func writeNewPrivateKey(path string, pemData []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(pemData); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
