# Contributing

Thanks for taking the time! For anything that changes behavior (HTTP contract,
environment variables, file-format handling), please open an issue first to
agree on the design.

## Development setup

Docker and `make` are the whole toolchain — the Go compiler runs in a
container (`golang:1.26`) through the Makefile harness, with named cache
volumes for modules and build cache. No host Go installation is needed.

## Build and test

```bash
make test   # gofmt + go vet + unit suite; prints SUITE-RAN when tests ran
make build  # static linux/amd64 binary into dist/
docker build -t dms-password-bridge:dev .   # the published scratch image
```

The unit suite covers the accounts-file writer (against glibc `crypt(3)`
ground-truth vectors), the per-domain routing and the full HTTP contract
against a fake IMAP server.

## Conventions

- English everywhere: commits, code comments, docs, PR bodies.
- Work on a branch and open a PR against `main`; direct pushes are blocked,
  merges are squash-only.
- Keep the change scoped to what the PR says it does.
- No real secrets, tokens or credentials in files, commits or logs.
- `PWAPI_*` environment names and the `POST /change/<token>` form fields are
  the public contract — renaming them needs a dedicated, documented change.

## Known gotchas

- **Hash correctness is non-negotiable.** The image replaces a
  `$6$` sha512-crypt digest in `postfix-accounts.cf`, and Dovecot rejects
  digests that are invalid for glibc even when the generating library
  self-verifies them (one dependency was dropped over exactly this, with
  roughly 4% of password/salt pairs producing broken digests). Any change to
  hashing must be validated against glibc ground-truth vectors and a
  randomized sweep verified with an independent oracle (passlib or glibc
  `crypt(3)` itself), not just round-tripped.
- `PWAPI_ACCOUNTS_FILE` accepts a comma-separated list (fan-out write) and
  `PWAPI_IMAP_URL_BY_DOMAIN` routes current-password verification by the
  login domain; both are exercised in the test suite — keep them covered.
- CI runs `make test` and builds both architectures on every PR; images are
  published solely by the release workflow. Publishing from a workstation is
  not supported.
- Releases are tag-driven by the maintainer: push a `vX.Y.Z` tag and the
  workflow builds, publishes (ghcr + Docker Hub) and writes the GitHub
  release with a changelog.
