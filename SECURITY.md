# Security Policy

## Reporting a vulnerability

Please use [GitHub private vulnerability
reporting](https://github.com/Wu-Wu/dms-password-bridge/security/advisories/new)
— do not open a public issue. Single-maintainer project: expect a personal
best-effort response within a few days, no SLA.

## Supported versions

| Version | Supported |
| --- | --- |
| latest release (now `v0.1.0`, `latest`) | ✅ |
| older tags | ❌ as-is; fixes ship as a new tag, no backports without a security reason |

## Scope

In scope:

- the Go service (`cmd/`, `internal/`): token comparison, the change handler, IMAP
  verification (STARTTLS/TLS and certificate checks), the sha512-crypt
  implementation and the atomic `postfix-accounts.cf` writer
- the release pipeline: the CI/CD workflow, image publishing, digest identity
  across registries

Out of scope (report upstream instead):

- docker-mailserver, Postfix and Dovecot —
  [docker-mailserver/docker-mailserver](https://github.com/docker-mailserver/docker-mailserver/security/policy)
- Roundcube core and its `password` plugin —
  [roundcube security contact](https://roundcube.net/security/)
- the Go standard library — [golang/go security
  policy](https://github.com/golang/go/security)

## Security-relevant design

- Authorization is a shared secret: `POST /change/<token>` is rejected with
  `403` unless the path token equals `PWAPI_TOKEN` (constant-time compare).
  Treat the token as a credential and keep it out of URLs you log or share.
- The new password is only written after the current one is accepted by the
  IMAP server for that account (`PWAPI_IMAP_URL*`), so a leaked token alone
  is not enough to take over an account — unless verification is configured
  off, in which case it is.
- Passwords never reach the logs; the log line records user, status code and
  outcome only.
- The accounts file is rewritten atomically (temp file in the same directory,
  then rename) and only the matching account line changes. The container
  needs write access to the DMS config volume — size its `user:` to the
  volume owner and mount it rw only where required.
- Nothing else is persisted or sent anywhere: the service talks to the IMAP
  server you configure and touches the accounts file(s) listed in
  `PWAPI_ACCOUNTS_FILE`, nothing more. Keep the listener reachable only from
  the webmail container's network.
