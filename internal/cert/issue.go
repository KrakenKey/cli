package cert

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/csr"
	"github.com/krakenkey/cli/internal/output"
)

// IssueOptions holds parameters for the `cert issue` command.
type IssueOptions struct {
	Domain       string
	SANs         []string
	KeyType      string // csr.DefaultKeyType ("ecdsa-p384") when empty
	Org          string
	OU           string
	Locality     string
	State        string
	Country      string
	KeyOut       string // path for private key PEM, default: ./<domain>.key; see RunIssue for an existing file
	CSROut       string // path for CSR PEM, default: ./<domain>.csr
	Out          string // path for certificate PEM, default: ./<domain>.crt
	ChainOut     string // path for chain PEM, default: ./<domain>.chain.crt
	FullchainOut string // path for fullchain PEM, default: ./<domain>.fullchain.crt
	AutoRenew    *bool  // nil leaves the API default (on); true/false are sent explicitly
	Wait         bool
	PollInterval time.Duration
	PollTimeout  time.Duration
}

// RunIssue generates a CSR + private key locally, submits the CSR, and optionally
// polls until the certificate is issued.
//
// A private key that already exists at the key path may be in use by a
// server, so it is not touched before KrakenKey accepted the request. The
// new key waits in <key-out>.pending. With opts.Wait it is installed
// together with the certificate, chain, full chain and CSR once the
// certificate is issued, the way `cert renew --new-key` does it. Without
// opts.Wait it is installed right after the request was accepted, and the
// old key is kept as <key-out>.bak.
func RunIssue(ctx context.Context, client *api.Client, printer *output.Printer, opts IssueOptions) error {
	keyType := opts.KeyType
	if keyType == "" {
		keyType = csr.DefaultKeyType
	}

	keyOut := opts.KeyOut
	if keyOut == "" {
		keyOut = opts.Domain + ".key"
	}
	csrOut := opts.CSROut
	if csrOut == "" {
		csrOut = opts.Domain + ".csr"
	}

	printer.Info("Generating %s key pair...", keyType)

	result, err := csr.Generate(keyType, csr.Subject{
		CommonName:         opts.Domain,
		Organization:       opts.Org,
		OrganizationalUnit: opts.OU,
		Locality:           opts.Locality,
		State:              opts.State,
		Country:            opts.Country,
	}, opts.SANs)
	if err != nil {
		return fmt.Errorf("generate CSR: %w", err)
	}

	// The key is never sent to the API.
	r := &rotation{
		client:  client,
		printer: printer,
		opts:    RenewOptions{Wait: opts.Wait, PollInterval: opts.PollInterval, PollTimeout: opts.PollTimeout},
		keyOut:  resolveTarget(keyOut),
		csrOut:  resolveTarget(csrOut),
		csrPem:  string(result.CSRPem),
		verb:    "issued",
	}
	r.pending = r.keyOut + pendingKeySuffix
	outputs := certOutputs{Out: opts.Out, ChainOut: opts.ChainOut, FullchainOut: opts.FullchainOut}
	r.outputs = outputs.withDefaults(opts.Domain).resolved()

	info, statErr := os.Lstat(r.keyOut)
	special := statErr == nil && !info.Mode().IsRegular() // e.g. /dev/stdout
	replacing := statErr == nil && !special
	if replacing {
		if err := r.writePending(result.PrivateKeyPem); err != nil {
			return err
		}
	} else {
		write := writeNewPrivateKey
		if special {
			write = func(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }
		}
		if err := write(r.keyOut, result.PrivateKeyPem); err != nil {
			return fmt.Errorf("write private key: %w", err)
		}
		printer.Info("Private key saved to %s", keyOut)

		// Write CSR for reference.
		if err := saveFile("CSR", csrOut, result.CSRPem); err != nil {
			return err
		}
		printer.Info("CSR saved to %s", csrOut)
	}

	// Submit CSR.
	resp, err := client.CreateCert(ctx, string(result.CSRPem))
	if err != nil {
		err = fmt.Errorf("submit CSR: %w", err)
		switch {
		case !replacing:
			return err
		case temporary(err):
			return fmt.Errorf("%w. It is not known whether KrakenKey accepted the request, so the new key stays at %s; %s was not changed. If `krakenkey cert list` shows a new certificate for %s, run `%s` to install it",
				err, r.pending, r.keyOut, opts.Domain, r.installCommand("<id>"))
		}
		return fmt.Errorf("%w. %s, and %s was not changed", err, r.discardPending(), r.keyOut)
	}
	r.id = resp.ID
	r.finish = fmt.Sprintf("run `%s` to finish", r.installCommand(strconv.Itoa(resp.ID)))
	printer.Info("Certificate request submitted (ID: %d, status: %s)", resp.ID, resp.Status)

	applyAutoRenew(ctx, client, printer, resp.ID, opts.AutoRenew)

	if !opts.Wait {
		if replacing {
			if err := r.installKeyOnly(result.CSRPem); err != nil {
				return err
			}
		}
		printer.JSON(resp)
		printer.Success("Certificate %d submitted — run `krakenkey cert show %d` to check status", resp.ID, resp.ID)
		return nil
	}

	cert, err := PollUntilDone(ctx, client, printer, resp.ID, opts.PollInterval, opts.PollTimeout)
	if err != nil {
		if replacing {
			return fmt.Errorf("%w. The new key stays at %s and %s was not changed; %s", err, r.pending, r.keyOut, r.finish)
		}
		return err
	}

	if cert.Status == api.CertStatusFailed {
		err := failedError(cert, "certificate issuance failed for %s", opts.Domain)
		if replacing {
			return fmt.Errorf("%w. The new key stays at %s and %s was not changed: fix the cause, run `krakenkey cert retry %d`, then %s",
				err, r.pending, r.keyOut, resp.ID, r.finish)
		}
		return err
	}

	if replacing {
		key, err := readPrivateKey(r.pending)
		if err != nil {
			return fmt.Errorf("read %s: %w", r.pending, err)
		}
		return r.install(ctx, cert, key)
	}

	if err := saveIssuedCert(ctx, client, printer, cert, opts.Domain, outputs); err != nil {
		return err
	}

	printer.JSON(cert)
	printer.Success("Certificate %d issued", cert.ID)
	return nil
}

// writePending writes the new key of `cert issue` to the pending file. A
// pending key left by an earlier run is kept under another name: KrakenKey
// may have issued a certificate for it.
func (r *rotation) writePending(keyPem []byte) error {
	if _, err := os.Lstat(r.pending); err == nil {
		aside, err := keepAside(r.pending)
		if err != nil {
			return fmt.Errorf("keep %s, left by an earlier run: %w", r.pending, err)
		}
		if err := os.Remove(r.pending); err != nil {
			return fmt.Errorf("remove %s: %w", r.pending, err)
		}
		r.printer.Warn("%s, left by an earlier run, was renamed to %s", r.pending, aside)
	}
	if err := writeNewPrivateKey(r.pending, keyPem); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	r.printer.Info("%s exists, so the new private key is saved to %s until the request succeeds", r.keyOut, r.pending)
	return nil
}

// installKeyOnly puts the pending key and the CSR in place before the
// certificate is issued (`cert issue` without --wait), and keeps the
// previous key.
func (r *rotation) installKeyOnly(csrPem []byte) error {
	bak, err := keepAside(r.keyOut)
	if err != nil {
		return fmt.Errorf("certificate %d was requested, but the previous key in %s could not be kept: %w. The new key stays at %s; %s", r.id, r.keyOut, err, r.pending, r.finish)
	}
	files := []installFile{
		{label: "Private key", path: r.keyOut, from: r.pending},
		{label: "CSR", path: r.csrOut, data: csrPem, perm: 0o644, inPlaceOK: true},
	}
	if _, err := installFiles(files); err != nil {
		return fmt.Errorf("certificate %d was requested, but %w. The new key is at %s if it was not moved yet, and the previous one is in %s", r.id, err, r.pending, bak)
	}
	if err := os.Chmod(bak, 0o600); err != nil {
		r.printer.Warn("could not limit the permissions of %s: %s", bak, err)
	}
	printSaved(r.printer, files)
	r.printer.Warn("The previous private key was kept as %s: certificates issued before now still need it, until you download certificate %d", bak, r.id)
	return nil
}

// installCommand is the command that installs the pending key and its
// certificate once KrakenKey has issued it.
func (r *rotation) installCommand(id string) string {
	return fmt.Sprintf("krakenkey cert renew %s --new-key --wait --key-out %s --out %s --chain-out %s --fullchain-out %s",
		id, r.keyOut, r.outputs.Out, r.outputs.ChainOut, r.outputs.FullchainOut)
}
