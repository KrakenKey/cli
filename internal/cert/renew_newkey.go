package cert

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/csr"
	"github.com/krakenkey/cli/internal/output"
)

// pendingKeySuffix is added to the key path to name the file that holds the
// new private key while its renewal runs.
const pendingKeySuffix = ".pending"

// rotation is one `cert renew --new-key` run.
type rotation struct {
	client  *api.Client
	printer *output.Printer
	id      int
	opts    RenewOptions
	keyOut  string      // where the key is installed (symlink resolved)
	pending string      // keyOut + ".pending": the new key until it is installed
	csrOut  string      // where the new CSR is installed (symlink resolved)
	outputs certOutputs // certificate, chain and full chain paths (defaults filled in)
	// stored is set when KrakenKey already held the pending key's CSR
	// before this run asked for a renewal (resuming an earlier run). The
	// pending key is then never removed: KrakenKey renews with that CSR.
	stored bool
	// csrPem is installed at csrOut when the API doesn't return the CSR.
	csrPem string
	// verb is what happened to the certificate, for messages: "renewed"
	// or, for `cert issue`, "issued".
	verb string
	// finish tells how to finish a run that kept its pending key.
	finish string
}

const runAgain = "run the same command again to finish"

// runRenewNewKey renews a certificate with a newly generated private key:
// the API's renew endpoint with a csrPem body, which renews with that CSR
// and stores it in place of the old one. Renewals don't count toward the
// plan's monthly or total certificate limits, unlike `cert issue`.
//
// The key on disk must keep matching the certificate on disk. The new key
// is written to <key-out>.pending (0600) and moved over the key file, with
// the renewed certificate, chain, full chain and CSR, only once the renewal
// succeeded and the issued certificate is checked to use it. So --wait is
// required. Until then the old key and certificate stay in place:
//
//   - The API refuses the request (bad CSR, 409 already renewing, ...): the
//     pending key is removed.
//   - --if-due skips it as not due: the pending key is removed, and the
//     certificate files are brought up to date if they don't hold the
//     current certificate and it uses the key at --key-out.
//   - The renewal fails and KrakenKey keeps the current certificate
//     (renewalFailedAt set): KrakenKey also restores the old CSR, so the
//     pending key is removed.
//   - The renewal fails and the certificate ends "failed" (it had already
//     expired): KrakenKey keeps the new CSR, so a retry issues with it. The
//     pending key is kept; `cert retry` and then the same command finish.
//   - The wait times out or is interrupted, or the answer to the renew
//     request is lost: the renewal may go on with the new CSR, so the
//     pending key is kept.
//
// Running the same command again finishes a run that kept its pending key:
// if the certificate is issued with that key it is installed, if a renewal
// with that key's CSR is still running it is waited for, and if KrakenKey
// still holds that key's CSR it is renewed again with it. A pending key that
// KrakenKey no longer uses is removed and a new rotation starts.
//
// With --if-due, a renewal already running (in_progress) is not one with
// the new key: the new key is dropped, the command waits for that renewal
// and saves its certificate only if it uses the key already at --key-out.
func runRenewNewKey(ctx context.Context, client *api.Client, printer *output.Printer, id int, opts RenewOptions) error {
	if !opts.Wait {
		return errors.New("--new-key needs --wait: the new key is installed only once the renewed certificate is ready, so the command has to wait for it")
	}
	keyType := opts.KeyType
	if keyType == "" {
		keyType = csr.DefaultKeyType
	}
	if !csr.ValidKeyType(keyType) {
		return csr.UnsupportedKeyTypeError(keyType)
	}

	current, err := client.GetCert(ctx, id)
	if err != nil {
		return err
	}

	base := fileBase(current)
	keyOut := opts.KeyOut
	if keyOut == "" {
		keyOut = base + ".key"
	}
	csrOut := opts.CSROut
	if csrOut == "" {
		csrOut = base + ".csr"
	}
	r := &rotation{
		client:  client,
		printer: printer,
		id:      id,
		opts:    opts,
		keyOut:  resolveTarget(keyOut),
		csrOut:  resolveTarget(csrOut),
		outputs: opts.outputs().withDefaults(base).resolved(),
		verb:    "renewed",
		finish:  runAgain,
	}
	r.pending = r.keyOut + pendingKeySuffix

	// A pending key left by an earlier run that did not finish
	csrPem := ""
	if _, err := os.Lstat(r.pending); err == nil {
		done, resumeCSR, err := r.resume(ctx, current)
		if done || err != nil {
			return err
		}
		csrPem = resumeCSR
		r.stored = csrPem != ""
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check %s: %w", r.pending, err)
	}

	if csrPem == "" {
		subject, sans, err := renewalNames(current)
		if err != nil {
			return err
		}
		printer.Info("Generating %s key pair...", keyType)
		result, err := csr.Generate(keyType, subject, sans)
		if err != nil {
			return fmt.Errorf("generate CSR: %w", err)
		}
		if err := writeNewPrivateKey(r.pending, result.PrivateKeyPem); err != nil {
			return fmt.Errorf("write new private key: %w", err)
		}
		printer.Info("New private key saved to %s until the renewal succeeds", r.pending)
		csrPem = string(result.CSRPem)
	}

	return r.renew(ctx, csrPem)
}

// resume handles a pending key left by an earlier run, given the
// certificate as the API has it now. It returns done when it finished the
// command (installed, waited, or failed), or the CSR to renew with again
// when KrakenKey still holds the pending key's CSR. When KrakenKey no longer
// uses the pending key, it removes it and the caller starts over.
func (r *rotation) resume(ctx context.Context, c *api.TlsCert) (done bool, csrPem string, err error) {
	key, err := readPrivateKey(r.pending)
	if err != nil {
		return true, "", fmt.Errorf("read %s, left by an earlier --new-key run: %w. Remove it if you no longer need it", r.pending, err)
	}
	what := describeKey(key.Public())

	switch {
	case c.Status == api.CertStatusIssued && certUsesKey(c.CrtPem, key):
		r.printer.Info("Certificate %d is already issued with the new key in %s (from an earlier run); installing it", r.id, r.pending)
		return true, "", r.install(ctx, c, key)

	case c.Status == api.CertStatusFailed && csrUsesKey(c.RawCsr, key):
		return true, "", fmt.Errorf("certificate %d failed with the %s key in %s from an earlier run: %s. KrakenKey kept its CSR, so fix the cause, run `krakenkey cert retry %d`, then run this command again to install the key and certificate",
			r.id, what, r.pending, reasonOrUnknown(c), r.id)

	case !terminalStatuses[c.Status] && csrUsesKey(c.RawCsr, key):
		r.printer.Info("A renewal of certificate %d with the %s key in %s (from an earlier run) is still running; waiting for it", r.id, what, r.pending)
		// The API clears renewalFailedAt when a renewal starts, so any value
		// seen once this one finishes belongs to it.
		return true, "", r.wait(ctx, time.Time{}, key)

	case c.Status == api.CertStatusIssued && csrUsesKey(c.RawCsr, key):
		// KrakenKey still holds the pending key's CSR but the certificate
		// does not use it yet: renew again with that CSR.
		r.printer.Info("Renewing certificate %d again with the %s key in %s (from an earlier run)", r.id, what, r.pending)
		return false, c.RawCsr, nil
	}

	r.printer.Warn("Removing %s: certificate %d does not use it (an earlier --new-key run did not finish, and its renewal failed or was replaced)", r.pending, r.id)
	if err := os.Remove(r.pending); err != nil {
		return true, "", fmt.Errorf("remove %s: %w", r.pending, err)
	}
	return false, "", nil
}

// renew sends the renewal with csrPem, whose key is in r.pending, and
// handles the answer.
func (r *rotation) renew(ctx context.Context, csrPem string) error {
	key, err := readPrivateKey(r.pending)
	if err != nil {
		return fmt.Errorf("read %s: %w", r.pending, err)
	}

	sent := time.Now()
	resp, err := r.client.RenewCert(ctx, r.id, r.opts.IfDue, csrPem)
	if err != nil {
		if !apiAnswered(err) {
			return fmt.Errorf("%w. It is not known whether KrakenKey accepted the renewal, so the new key stays at %s; run the same command again to finish", err, r.pending)
		}
		outcome := r.discardPending()
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == 409 {
			return fmt.Errorf("%w. %s; run the command again once that renewal has finished (or add --if-due to wait for it)", err, outcome)
		}
		return fmt.Errorf("%w. %s", err, outcome)
	}
	since := waitReference(resp.ServerTime, sent)

	if resp.WasSkipped() {
		// A skipped renewal does not store the CSR, so the new key is unused
		outcome := r.discardPending()
		if resp.Reason != api.RenewSkipInProgress {
			r.printer.Info("%s. %s", notDueMessage(resp), outcome)
			saved, err := updateFiles(ctx, r.client, r.printer, r.id, r.opts.outputs(), &keyFiles{named: []string{r.keyOut}})
			if err != nil {
				return fmt.Errorf("certificate %d is not due for renewal, but %w. Run the command without --if-due to renew with a new key now", r.id, err)
			}
			r.printer.JSON(skippedRenewal{RenewResponse: resp, SavedFiles: saved})
			return nil
		}
		if r.stored {
			// Not reached: resume waits for a renewal with the stored CSR
			// instead of asking for another one
			return fmt.Errorf("a renewal of certificate %d is already running. %s; run the same command again once it has finished", resp.ID, outcome)
		}
		what := "already running"
		if resp.IsQueued() {
			what = "already waiting for a free slot"
		}
		r.printer.Info("A renewal of certificate %d is %s and does not use a new key. %s; waiting for that renewal, then keeping the key in %s", resp.ID, what, outcome, r.keyOut)
		return r.waitExisting(ctx, since)
	}

	if r.opts.IfDue && resp.Skipped == nil {
		r.printer.Info("The API did not say whether certificate %d was due (it may not support --if-due yet), so a renewal was started", resp.ID)
	}
	if resp.IsQueued() {
		r.printer.Info("The renewal of certificate %d waits for a free slot (the plan's concurrent pending limit); it starts on its own", resp.ID)
	}
	r.printer.Success("Renewal with a new %s key triggered for certificate %d (status: %s)", describeKey(key.Public()), resp.ID, resp.Status)
	return r.wait(ctx, since, key)
}

// wait polls a renewal with the pending key until it finishes, then
// installs the key and certificate, or reports the failure and keeps or
// removes the pending key depending on whether KrakenKey still holds its
// CSR.
func (r *rotation) wait(ctx context.Context, since time.Time, key crypto.Signer) error {
	c, err := PollUntilDone(ctx, r.client, r.printer, r.id, r.opts.PollInterval, r.opts.PollTimeout)
	if err != nil {
		return fmt.Errorf("%w. The renewal goes on in KrakenKey and the new key stays at %s; run the same command again to finish", err, r.pending)
	}
	switch {
	case c.Status == api.CertStatusFailed:
		return fmt.Errorf("renewal failed for certificate %d: %s. KrakenKey kept the new CSR, so the new key stays at %s: fix the cause, run `krakenkey cert retry %d`, then run this command again to install the key and certificate",
			r.id, reasonOrUnknown(c), r.pending, r.id)
	case renewalFailed(c, since):
		outcome := r.discardPending()
		return fmt.Errorf("%w. %s, and %s and the certificate files were not changed",
			renewalFailedError(c, "renewal failed for certificate %d", r.id), outcome, r.keyOut)
	case c.Status == api.CertStatusRevoked:
		outcome := r.discardPending()
		return fmt.Errorf("certificate %d was revoked while the renewal ran. %s and nothing was written", r.id, outcome)
	}
	return r.install(ctx, c, key)
}

// install puts the pending key, the renewed certificate, its chain and full
// chain, and the CSR in place, after checking that the certificate uses the
// pending key. Every file is fetched and written first; if anything is
// missing nothing is replaced and the pending key stays for another run.
func (r *rotation) install(ctx context.Context, c *api.TlsCert, key crypto.Signer) error {
	if !certUsesKey(c.CrtPem, key) {
		return fmt.Errorf("the certificate KrakenKey has for %d does not use the new key in %s, so nothing was installed", r.id, r.pending)
	}

	files, err := r.certFiles(ctx, c)
	if err != nil {
		return fmt.Errorf("certificate %d was %s with the new key, but %w. Nothing was installed and the new key stays at %s; %s", r.id, r.verb, err, r.pending, r.finish)
	}
	files = append([]installFile{{label: "Private key", path: r.keyOut, from: r.pending}}, files...)
	csrPem := c.RawCsr
	if csrPem == "" {
		csrPem = r.csrPem
	}
	if csrUsesKey(csrPem, key) {
		files = append(files, installFile{label: "CSR", path: r.csrOut, data: []byte(csrPem), perm: 0o644})
	}

	if _, err := installFiles(files); err != nil {
		return fmt.Errorf("certificate %d was %s with the new key, but %w. Files not replaced keep their old content; the new key is at %s if it was not moved yet", r.id, r.verb, err, r.pending)
	}
	for _, f := range files {
		r.printer.Info("%s saved to %s", f.label, f.path)
	}
	r.printer.JSON(c)
	r.printer.Success("Certificate %d %s with a new %s key", c.ID, r.verb, describeKey(key.Public()))
	return nil
}

// waitExisting waits for a renewal that was already running when --if-due
// asked for one with a new key. That renewal uses the CSR KrakenKey had,
// so its certificate is saved only if it uses the key already at keyOut.
func (r *rotation) waitExisting(ctx context.Context, since time.Time) error {
	c, err := PollUntilDone(ctx, r.client, r.printer, r.id, r.opts.PollInterval, r.opts.PollTimeout)
	if err != nil {
		return err
	}
	if c.Status == api.CertStatusFailed {
		return failedError(c, "renewal failed for certificate %d", r.id)
	}
	if renewalFailed(c, since) {
		return renewalFailedError(c, "renewal failed for certificate %d", r.id)
	}
	if c.Status != api.CertStatusIssued {
		return fmt.Errorf("certificate %d is %s; nothing was written", r.id, c.Status)
	}

	key, err := readPrivateKey(r.keyOut)
	if err != nil {
		return fmt.Errorf("certificate %d was renewed, but %s could not be read to check that the certificate uses it (%w), so nothing was written. Run the command again to renew with a new key, or `krakenkey cert download %d` to fetch the certificate", r.id, r.keyOut, err, r.id)
	}
	if !certUsesKey(c.CrtPem, key) {
		return fmt.Errorf("certificate %d was renewed with a different key than the one in %s, so nothing was written. Run the command again to renew with a new key", r.id, r.keyOut)
	}

	files, err := r.certFiles(ctx, c)
	if err != nil {
		return fmt.Errorf("certificate %d was renewed, but %w; nothing was written. Run `krakenkey cert download %d` to fetch it", r.id, err, r.id)
	}
	if _, err := installFiles(files); err != nil {
		return fmt.Errorf("certificate %d was renewed, but %w", r.id, err)
	}
	for _, f := range files {
		r.printer.Info("%s saved to %s", f.label, f.path)
	}
	r.printer.JSON(c)
	r.printer.Success("Certificate %d renewed with the key already in %s; run the command again to move it to a new key", c.ID, r.keyOut)
	return nil
}

// certFiles fetches the leaf, chain and full chain of an issued
// certificate. Unlike saveIssuedCert, all three are required: replacing the
// key next to a stale chain or full chain file would leave files that don't
// belong together.
func (r *rotation) certFiles(ctx context.Context, c *api.TlsCert) ([]installFile, error) {
	if c.CrtPem == "" {
		return nil, errors.New("the API returned no certificate PEM")
	}
	if c.ChainPem == "" {
		return nil, errors.New("the API returned no intermediate chain")
	}
	chain, err := r.client.GetCertChain(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("the full chain could not be fetched: %w", err)
	}
	if chain.FullChainPem == "" {
		return nil, errors.New("the API returned no full chain")
	}
	return []installFile{
		{label: "Certificate", path: r.outputs.Out, data: []byte(c.CrtPem), perm: 0o644},
		{label: "Full chain", path: r.outputs.FullchainOut, data: []byte(chain.FullChainPem), perm: 0o644},
		{label: "Chain", path: r.outputs.ChainOut, data: []byte(c.ChainPem), perm: 0o644},
	}, nil
}

// discardPending removes the pending key once KrakenKey is known not to use
// it, and says what happened to it for the message. When KrakenKey held the
// key's CSR before this run (r.stored) the key is kept: KrakenKey's next
// renewal uses that CSR. A failure to remove it is only a warning: the key
// was never installed.
func (r *rotation) discardPending() string {
	if r.stored {
		return fmt.Sprintf("The new key stays at %s because KrakenKey holds its CSR (run the same command again to finish)", r.pending)
	}
	if err := os.Remove(r.pending); err != nil && !os.IsNotExist(err) {
		r.printer.Warn("could not remove the unused new key %s: %s", r.pending, err)
	}
	return "The new key was discarded"
}

// apiAnswered reports whether err is the API's answer to a request (so it
// was not carried out), rather than a failure to get an answer at all.
func apiAnswered(err error) bool {
	var (
		apiErr   *api.APIError
		authErr  *api.ErrAuth
		notFound *api.ErrNotFound
		limited  *api.ErrRateLimit
	)
	return errors.As(err, &apiErr) || errors.As(err, &authErr) || errors.As(err, &notFound) || errors.As(err, &limited)
}

func reasonOrUnknown(c *api.TlsCert) string {
	if c.FailureReason != "" {
		return c.FailureReason
	}
	return "no reason given"
}
