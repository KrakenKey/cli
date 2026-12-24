package cert

import (
	"context"
	"errors"
	"fmt"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/output"
)

// certOutputs holds the output paths for an issued certificate. Empty paths
// fall back to ./<base>.crt, ./<base>.chain.crt and ./<base>.fullchain.crt.
type certOutputs struct {
	Out          string
	ChainOut     string
	FullchainOut string
}

// withDefaults fills in the default ./<base>.crt, ./<base>.chain.crt and
// ./<base>.fullchain.crt for empty paths.
func (p certOutputs) withDefaults(base string) certOutputs {
	if p.Out == "" {
		p.Out = base + ".crt"
	}
	if p.ChainOut == "" {
		p.ChainOut = base + ".chain.crt"
	}
	if p.FullchainOut == "" {
		p.FullchainOut = base + ".fullchain.crt"
	}
	return p
}

// resolved returns the paths with symlinks followed (see resolveTarget).
func (p certOutputs) resolved() certOutputs {
	return certOutputs{
		Out:          resolveTarget(p.Out),
		ChainOut:     resolveTarget(p.ChainOut),
		FullchainOut: resolveTarget(p.FullchainOut),
	}
}

// saveIssuedCert writes the leaf certificate, the intermediate chain and the
// full chain of an issued certificate to disk. It is shared by `cert issue`,
// `cert submit`, `cert renew` and `cert retry` so all of them write the same
// files once the certificate is ready. base names the default files when a
// path is empty.
//
// A chain file the user asked for (asked has its path) that cannot be
// written is an error, so scripts that deploy the full chain do not carry on
// with a missing or stale file. The error says the leaf was saved and how to
// fetch the chain later. A chain file that was not asked for only produces a
// warning.
func saveIssuedCert(ctx context.Context, client *api.Client, printer *output.Printer, c *api.TlsCert, base string, asked certOutputs) error {
	if c.CrtPem == "" {
		return nil
	}
	paths := asked.withDefaults(base)
	target := paths.resolved()

	var missing []error
	required := []installFile{certFile("Certificate", target.Out, c.CrtPem)}
	var optional []installFile
	add := func(f installFile, asked bool) {
		if asked {
			required = append(required, f)
		} else {
			optional = append(optional, f)
		}
	}

	if c.ChainPem != "" {
		add(certFile("Chain", target.ChainOut, c.ChainPem), asked.ChainOut != "")
	} else if asked.ChainOut != "" {
		missing = append(missing, chainNotSavedError(c.ID, paths.Out, "intermediate chain", FormatChain, paths.ChainOut,
			errors.New("the API returned no intermediate chain")))
	}

	chain, err := client.GetCertChain(ctx, c.ID)
	switch {
	case err == nil:
		add(certFile("Full chain", target.FullchainOut, chain.FullChainPem), asked.FullchainOut != "")
	case asked.FullchainOut != "":
		missing = append(missing, chainNotSavedError(c.ID, paths.Out, "full chain", FormatFullchain, paths.FullchainOut, err))
	default:
		printer.Warn("full chain not saved, could not fetch it: %s. Run `krakenkey cert download %d --format %s` to fetch it later",
			err, c.ID, FormatFullchain)
	}

	if _, err := installFiles(required); err != nil {
		return err
	}
	printSaved(printer, required)
	for _, f := range optional {
		if _, err := installFiles([]installFile{f}); err != nil {
			printer.Warn("%s not saved: %s", f.label, err)
			continue
		}
		printSaved(printer, []installFile{f})
	}
	return errors.Join(missing...)
}

// certFile is a certificate file for installFiles.
func certFile(label, path, pemData string) installFile {
	return installFile{label: label, path: path, data: []byte(pemData), perm: 0o644, inPlaceOK: true}
}

func printSaved(printer *output.Printer, files []installFile) {
	for _, f := range files {
		printer.Info("%s saved to %s", f.label, f.path)
	}
}

func chainNotSavedError(id int, certOut, what, format, path string, cause error) error {
	return fmt.Errorf("certificate %d was saved to %s, but the %s was not: %w. Run `krakenkey cert download %d --format %s --out %s` to fetch it later",
		id, certOut, what, cause, id, format, path)
}

// applyAutoRenew sets the auto-renew preference on a newly submitted
// certificate. A nil value leaves the API default (on) untouched and makes no
// request. A failure is reported on stderr but is not fatal: the certificate
// request itself already succeeded, and the setting can be changed afterwards
// with `krakenkey cert update`.
func applyAutoRenew(ctx context.Context, client *api.Client, printer *output.Printer, id int, autoRenew *bool) {
	if autoRenew == nil {
		return
	}
	if _, err := client.UpdateCert(ctx, id, autoRenew); err != nil {
		verb, state := "enable", "true"
		if !*autoRenew {
			verb, state = "disable", "false"
		}
		printer.Error("Failed to %s auto-renew for certificate %d: %s (the certificate keeps the API default; run `krakenkey cert update %d --auto-renew=%s` to retry)", verb, id, err, id, state)
	}
}
