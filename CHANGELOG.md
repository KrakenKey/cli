# Changelog

Notable changes to the KrakenKey CLI. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- Releases are signed. `checksums.txt.sigstore.json` is a Sigstore signature for `checksums.txt`, made by the release workflow without a stored key. The README shows how to check it with cosign.

---

## [v0.9.2] — 2026-12-24

### Fixed
- `cert renew --if-due --wait` left an outdated certificate on disk when KrakenKey had already renewed it on its own, or when an earlier run stopped before its renewal finished: every later run said "not due", exited 0 and wrote nothing, until the old certificate expired. A run that is not due now compares the output files with KrakenKey's current certificate and saves the certificate, chain and full chain that are missing or outdated. It creates files named with `--out`, `--chain-out` and `--fullchain-out`, and only updates default files that exist. It writes nothing and exits 1 if the certificate is for another private key than the one in place or a file also holds a private key, and leaves files that are newer than KrakenKey's certificate alone. With `--output json`, `savedFiles` lists the files written. The same applies to `--new-key --if-due`. If you use the cron job or systemd timer from the README, upgrade, or add the `cert download` commands from "CLI v0.9.1 and older" in the README.
- Waiting for a certificate (`--wait`) no longer stops at the first request that gets no answer, a rate limit or a server error. It tries again until `--poll-timeout`.
- `cert issue` replaced an existing private key before KrakenKey had accepted the request, so a refused request left a key that didn't match the certificate, and the old key was gone. An existing key now stays until the request is accepted. With `--wait`, the new key is installed together with its certificate; if that doesn't finish, the error shows the command that does. Without `--wait`, the old key is kept as `<key-out>.bak`.
- `cert renew --wait` and `cert retry --wait` check that the certificate fits the private key in place before they replace a certificate for another key. They write nothing when a certificate was revoked while they waited.
- Certificate files are written to a temporary file and renamed into place, so a full disk or a crash can't leave a cut-off file. If one of the files you named can't be written, none is replaced. Permissions, owner, group and symlinks are kept.
- Default file names use the certificate ID when the common name the API returns is not a plain host name, so they always stay in the working directory.

### Build
- Built with Go 1.27.5 (was 1.26.12)
- Releases can be cut from the Actions tab: the new `Cut release` workflow checks the version, changelog and CI result, tags `main` and starts the release workflow on the tag. Pushing a tag still works.

## [v0.9.1] — 2026-12-14

### Fixed
- `cert show`, `cert download`, `cert revoke` and `cert delete` panicked (nil pointer dereference, exit 2) when the certificate ID was not an integer, for example `krakenkey cert show abc`. They now print `certificate ID must be an integer, got "abc"` and exit 5, like the other cert commands. `cert renew`, `cert retry` and `cert update` no longer print that error twice.
- Domain, endpoint, API key, region and probe IDs are now escaped in request paths. Before, an ID containing `/`, `?` or `#` was sent as part of the URL, so a mistyped or untrusted value such as `../users/1` could send the request to a different API route.

## [v0.9.0] — 2026-12-11

### Security
- Builds use Go 1.26.12, which fixes three `net/http` vulnerabilities that govulncheck found reachable from the CLI on Go 1.26.11: GO-2026-7049 (CVE-2026-97053, an HTTP/2 connection through an HTTPS proxy pooled under the target's authority), GO-2026-7051 (CVE-2026-97044, excessive CPU use in IDNA processing) and GO-2026-7052 (CVE-2026-97047, excessive CPU use when handling many HTTP/2 trailers). `go.mod` now sets `toolchain go1.26.12`, and CI, the release workflow and the Dockerfile build stage pin Go 1.26.12 instead of `1.26`, so a build can't pick up an older patch release. CI also runs govulncheck.

### Changed
- New private keys default to ECDSA P-384 (`ecdsa-p384`) instead of P-256, for `cert issue --key-type` and the new `cert renew --new-key`. The NSA's December 2026 post-quantum advisory lists only P-384 and P-521 as curves to keep using for ECDSA and ECDH; P-384 is the default as a precaution until post-quantum certificates are available. P-256 still works with `--key-type ecdsa-p256`. Existing certificates keep their key: renewals reuse the stored CSR until the certificate is rotated with `cert renew --new-key` or issued again. P-384 CSRs are signed with ECDSA SHA-384. See "Moving to P-384" in the README.
- `cert issue` sets `0600` on an existing key file it overwrites. Before, a file that already existed kept its permissions.

### Added
- `rsa-3072` key type for `cert issue --key-type` and `cert renew --new-key --key-type`.
- `cert renew <id> --new-key --wait` renews a certificate with a newly generated private key, so an existing certificate can move to P-384 (or another key type) without issuing a new one. Renewals don't count toward the monthly or total certificate limits. The CSR has the same names as the current certificate, taken from its stored CSR, and is sent in the renew request (`POST /certs/tls/:id/renew` with `csrPem`). The new key is written to `<key-out>.pending` (`0600`) and moved over `--key-out` (default `./<cn>.key`), together with the certificate, chain, full chain and CSR (`--csr-out`, default `./<cn>.csr`), only after the renewal succeeded and the certificate is checked to use it; each file is written to a temporary file first and renamed into place. If the renewal is refused, not due (`--if-due`) or fails while KrakenKey keeps the current certificate, the new key is removed and no file changes. If the wait times out, the answer is lost, or the certificate ends `failed` (KrakenKey keeps the new CSR), the pending key is kept and running the same command again finishes the rotation. `--new-key` requires `--wait`; `--key-type`, `--key-out` and `--csr-out` are only accepted with `--new-key`. With `--if-due`, a renewal that is already running does not use the new key: the new key is dropped and that renewal's certificate is saved only if it uses the key already at `--key-out`.

### Documentation
- README: the Scheduled renewals section said every renewal counts against the monthly certificate limit and gave a 5-day window for the free plan. Renewals don't count toward that limit, and the Starter window is 10 days.

---

## [v0.8.2] — 2026-10-14

### Fixed
- `cert renew --wait` and `cert retry --wait` now fail when the renewal they waited for failed but KrakenKey kept the current certificate. Newer APIs (KrakenKey/app#201) leave a still-valid certificate `issued` after a failed renewal, with the old PEM, `renewalFailedAt` and `failureReason`, instead of moving it to `failed`. The CLI read that as success: it printed "renewed", saved the old certificate again and exited 0. It now treats `issued` with a `renewalFailedAt` at or after the request (by the API's `Date` header, allowing two minutes of clock difference) as a failed renewal: nothing is written, and it exits 1 with `renewal failed for certificate <id>: <reason>; the current certificate is still in place (expires <date>)`. APIs that don't send `renewalFailedAt` behave as before. `cert show` prints the failed renewal and its reason. (#65)
- `cert renew --if-due` handles the `in_progress` skip, sent when a renewal is already running or waiting for a free slot. It printed "is not due for renewal" and stopped; it now prints `A renewal of certificate <id> is already running` (or `already waiting for a free slot`) and doesn't start another. With `--wait` it waits for that renewal like one it started, honoring `--poll-timeout`, then saves the certificate or reports the failure. Both skips still exit 0. With `--output json` the skip response passes through `reason` and `queued`; after waiting, the certificate is printed. (#64, #65)
- `cert renew --if-due` says when it tries again after a failed renewal: the API skips as `not_due` until its retry time and sends `retryAfter`, which the note now includes (and `--output json` passes through). (#65)
- `cert retry` describes that it also renews again a certificate whose last renewal failed; its `--output json` passes through `queued` for that case. (#65)

---

## [v0.8.1] — 2026-10-07

### Fixed
- `cert issue --auto-renew=false` and `cert submit --auto-renew=false` now turn auto-renewal off. Before, the flag was a plain boolean that only did anything when true, so `false` was ignored and the API default (on) applied. The flag now has three states: not given leaves the API default (on), `--auto-renew=true` sets it on explicitly, and `--auto-renew=false` sends an update after the CSR is submitted. A bare `--auto-renew` still means true, so existing scripts and the GitHub Action keep working; give false as `--auto-renew=false` (a space-separated `false` is not read as the value). If that update fails, the error is printed with the command to retry and the command still succeeds, since the certificate request was accepted. The help text now says the default is on. (#60)

---

## [v0.8.0] — 2026-10-06

### Added
- Homebrew install for macOS and Linux: `brew install krakenkey/tap/krakenkey`. Each release updates the cask in [KrakenKey/homebrew-tap](https://github.com/KrakenKey/homebrew-tap); prereleases don't. (#42)
- `auth keys list` shows each key's access and when it was last used. The new **Access** column reads `full`, a preset name (`read-only`, `cert-renewal`, `probe`) or `custom: <scopes>`, followed by any domain, certificate or IP limits. With `--output json` the list now passes through `lastUsedAt`, `lastUsedIp`, `scopes`, `allowedDomainIds`, `allowedCertIds` and `allowedIps`. Limits are set when a key is created in the dashboard (KrakenKey/app#122). Older APIs return none of these fields, and those keys show as `full`.
- Linux `.deb` and `.rpm` packages for amd64 and arm64 are attached to each release, named like the archives (`krakenkey_<version>_linux_<arch>.deb` / `.rpm`) and listed in `checksums.txt`. They install the binary to `/usr/bin/krakenkey`, so `sudo apt install ./krakenkey_*.deb` or `sudo dnf install ./krakenkey_*.rpm` works without unpacking an archive. Signed apt and dnf repositories are tracked in #46.

### Fixed
- `--help` on any subcommand now prints its usage and exits 0. Before, it also printed `Error: pflag: help requested` and exited 1, and commands with no flags of their own (`auth status`, `auth logout`, `auth keys list`, `domain list`, `account show`, `account plan`, `endpoint list`, `endpoint probes`) ignored `--help` and called the API. Those commands now reject unknown flags with an error instead of ignoring them. (#52)

### Documentation
- README: the binary download example used `releases/latest/download/krakenkey_linux_amd64.tar.gz`, which doesn't exist because archive names include the version. It now sets `VERSION` and downloads the versioned archive.

---

## [v0.7.1] — 2026-10-05

### Fixed
- `cert retry --wait` now saves the certificate, chain and full chain once issuance finishes, the same way `cert issue --wait` and `cert renew --wait` do. It previously waited and then wrote nothing, so you had to run `cert download` afterwards. `cert retry` gains `--out`, `--chain-out` and `--fullchain-out` (defaults `./<cn>.crt`, `./<cn>.chain.crt`, `./<cn>.fullchain.crt`), and a missing chain is handled the same way as for the other commands. If the retry fails again, nothing is written. With `--output json`, `retry --wait` now prints the issued certificate object instead of the initial `{"id","status"}` response. (#48)

### Documentation
- README: the `cert issue`, `cert submit` and Certificate chain tables listed `./<domain>.chain.pem` and `./<domain>.fullchain.pem` as the default chain file names. The CLI has always written `.chain.crt` and `.fullchain.crt`, so the tables now say that, and so does the v0.2.0 entry below. No CLI change. (#49)
- README: new "Do not rely on AIA chain repair" subsection under Certificate chain. It lists which clients download a missing intermediate from the leaf's AIA `caIssuers` URL and which never do, explains why the full chain is the file to deploy, and shows how to check a server or chain file with `openssl`. CA/Browser Forum ballot SC104 (passed 2026-09-03) makes the AIA extension optional in TLS subscriber certificates, so leaf-only deployments will get less reliable over time. No CLI change.
- README: new Troubleshooting section for the `ACME challenge delegation missing` and `mismatch` failures. It explains where the reason shows up, that KrakenKey does not retry these on its own, and how to recover with `domain check` and `cert retry`. No CLI change.

---

## [v0.7.0] — 2026-10-04

### Added
- `cert renew --if-due` renews only when the certificate is inside the plan's renewal window. Otherwise it prints `Certificate <id> is not due for renewal (expires <date>, renewal window <n> days)` and exits 0 without polling, so it is safe to run from cron or a systemd timer. With `--output json` it prints the API response (`skipped`, `reason`, `expiresAt`, `renewalWindowDays`). Requires an API that supports `?ifDue=true` (KrakenKey/app#126); older APIs ignore it and renew, and the CLI says so. (#45)

### Fixed
- `cert renew --wait` now saves the renewed certificate, chain and full chain once the renewal finishes, the same way `cert issue --wait` does. It previously waited and then wrote nothing, so the files on disk kept the old certificate. `cert renew` gains `--out`, `--chain-out` and `--fullchain-out` (defaults `./<cn>.crt`, `./<cn>.chain.crt`, `./<cn>.fullchain.crt`). With `--output json`, `renew --wait` now prints the renewed certificate object instead of the initial `{"id","status"}` response. (#43)
- `cert issue --wait`, `cert submit --wait` and `cert renew --wait` no longer skip the full chain silently when it cannot be fetched. If you passed `--fullchain-out` (or `--chain-out` and the API returned no intermediate chain), the command now exits 1 with an error that says the leaf certificate was saved and gives the `krakenkey cert download <id> --format fullchain --out <path>` command to fetch the chain later. Without an explicit chain flag it prints a warning on stderr and still exits 0. (#44)

---

## [v0.6.1] — 2026-10-03

### Changed
- `auth --help`, the README and the message after `auth login --web` no longer suggest `auth keys delete` for revoking a key. The API refuses `auth keys create` and `auth keys delete` from an API key (KrakenKey/app#115), so the help now says they need a dashboard session and points to `auth login --web` and the dashboard instead.

---

## [v0.6.0] — 2026-10-03

### Added
- `krakenkey auth login --web` signs in through the dashboard instead of a pasted key. It prints a link and a short code (and opens the browser unless `--no-browser`); approving in the dashboard creates an API key named `CLI login: <hostname>`, which the CLI saves. Requires an API with device login (KrakenKey/app#117). (#38)

### Changed
- Requests made without an API key no longer send an empty `Authorization: Bearer` header. (#38)

---

## [v0.5.0] — 2026-10-03

### Added
- `krakenkey domain check <name>...` checks the DNS records for the names on a certificate: one `_acme-challenge` CNAME per name and, with a working API key, the ownership TXT. Reports `ok`, `missing`, `wrong` or `conflict` per record, exits 1 until all are in place, and `--wait` re-checks until they are. `--resolver` queries a specific DNS server. (#34)
- `KK_ACME_ZONE` overrides the challenge delegation zone (default `acme.krakenkey.io`). (#34)
- `cert show` prints the failure reason for failed certificates, and `cert issue`, `submit`, `renew` and `retry` with `--wait` include it in their error, e.g. a missing `_acme-challenge` CNAME. Requires an API that returns `failureReason`; older APIs keep the previous messages. (#36)

### Changed
- `domain add` now prints the `_acme-challenge` CNAME alongside the TXT record, and its JSON output gains a `dnsRecords` array. Issuance has required the CNAME since the API started checking delegation before each order. (#34)

### Fixed
- Text output no longer prints the raw JSON response above the human-readable output. JSON is written only with `--output json` / `KK_OUTPUT=json`. (#35)

---

## [v0.4.0] — 2026-09-04

### Changed
- Config file with permissions broader than `0600` (readable or writable by group/other) now causes `krakenkey` to refuse to load it and exit with a configuration error, instead of printing a warning and continuing. Not enforced on Windows. Fix with `chmod 600 ~/.config/krakenkey/config.yaml`. (#22)
- Docker images migrated to GitHub Container Registry (`ghcr.io/krakenkey/cli`). The `docker.io/krakenkey/cli` image is no longer updated. Pull with `docker pull ghcr.io/krakenkey/cli:latest`. (#14)
- Multi-platform images now use the GoReleaser `dockers_v2` format — a single OCI image index serves both `amd64` and `arm64` architectures. Per-architecture tags (e.g., `v0.2.0-amd64`) are no longer published. (#14)
- Version tags published on each release: `vMAJOR.MINOR.PATCH`, `vMAJOR.MINOR`, `vMAJOR`, and `latest`. (#14)

### Build
- golangci-lint pinned to v2.13.2 in CI (was floating `@latest`); `actions/checkout` and `actions/setup-go` bumped to v7. (#29)

---

## [v0.3.0] — 2026-05-19

### Added
- **Certificate chain** documentation: cert chain flags and certificate chain section in README. (#11)
- This CHANGELOG. (#12)

### Build
- GitHub Actions bumped: `docker/setup-qemu-action` v3→v4, `docker/setup-buildx-action` v3→v4, `docker/login-action` v3→v4, `goreleaser/goreleaser-action` v6→v7. (#13)

---

## [v0.2.0] — 2026-05-14

### Added
- `cert issue` / `cert submit`: `--chain-out` flag (default `./<domain>.chain.crt`) — writes the intermediate CA chain to disk alongside the leaf certificate.
- `cert issue` / `cert submit`: `--fullchain-out` flag (default `./<domain>.fullchain.crt`) — writes leaf + intermediates.
- `cert download`: `--format` flag with values `cert` (leaf only, default), `chain` (intermediates only), and `fullchain` (leaf + intermediates).
- `cert show` now displays per-entry details for each intermediate in the chain (subject, issuer, fingerprint, expiry).
- **Certificate chain** section in README explaining the three output files and when to use each.
- Updated CI/CD examples in README to include `--fullchain-out`.
- `endpoint region add` / `region remove` commands now note the Starter tier requirement in README.

### Depends on
- KrakenKey/app v0.4.0 or later (for `GET /certs/tls/:id/chain` backend endpoint)

---

## [v0.1.0] — 2026-03-27

### Added
- Initial release: `auth`, `domain`, `cert`, `endpoint`, and `account` command groups.
- ECDSA P-256 / P-384 and RSA 2048 / 4096 CSR generation using Go `crypto` stdlib. Private keys are never sent to the API.
- Configuration stored in `~/.config/krakenkey/config.yaml` (respects `XDG_CONFIG_HOME`), created with `0600` permissions.
- Text (default, colored with spinners) and JSON (`--output json`) output modes.
- Exit codes 0–5 for success, general error, auth error, not-found, rate limit, and config error.
- Multi-architecture Docker image (`ghcr.io/krakenkey/cli`) for amd64 and arm64.
- `endpoint` command with subcommands for CRUD, probe assignment, hosted region management, and on-demand TLS scan.
- Migrated from Go stdlib `flag` to `pflag` for POSIX-style double-dash flags.
- 38 unit tests covering certificate issue, submit, download, and auth flows.
