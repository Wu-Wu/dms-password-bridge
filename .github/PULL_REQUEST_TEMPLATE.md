<!-- Describe what the PR does, English, completed work only. Link related
     issues. -->

## Test evidence

- [ ] `cmd/` or `internal/` change: `make test` passes locally (output contains `SUITE-RAN`)
- [ ] touching hashing code: glibc vectors plus an oracle-verified randomized
      sweep are attached (see CONTRIBUTING.md "Known gotchas")
- [ ] Dockerfile change: `docker build -t dms-password-bridge:dev .` succeeds
- [ ] docs-only change: nothing above applies

## Hygiene

- [ ] comments, docs and commit messages are English
- [ ] no secrets, tokens or real credentials (registry credentials live in
      repository secrets only)
- [ ] README updated when it now describes something else
- [ ] scope limited to what this PR says it does
