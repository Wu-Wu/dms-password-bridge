# E2E demo stack

A throwaway stack that exercises the full password-change flow against four
docker-mailserver generations at once: **DMS 15, 16, 17 and 18** run side by
side with one Roundcube and one `dms-password-bridge`. Every artifact (TLS
certs, DMS configs, the compose file, Roundcube wiring) is generated into
`.runtime/`, which is gitignored — nothing sensitive lives in the repo.

| Service | Image (default, all from ghcr) | Notes |
| --- | --- | --- |
| `mail15` | `ghcr.io/docker-mailserver/docker-mailserver:15.1.0` | domain `m15.test` |
| `mail16` | `...:16.0.1` | domain `m16.test` |
| `mail17` | `...:17.0.0` | domain `m17.test` |
| `mail18` | `...:18.1.1` | domain `m18.test` |
| `bridge` | `ghcr.io/wu-wu/dms-password-bridge:latest` | one bridge, fan-out to all four |
| `webmail` | `ghcr.io/wu-wu/roundcubemail:1.7.7-re2` | `http://127.0.0.1:18090` |

The trusted-network setting differs by generation, and the stack aligns it:
DMS ≤ 17 gets `PERMIT_DOCKER=network` (which is `172.16.0.0/12` hardcoded),
DMS ≥ 18 replaced that option and gets `DMS_TRUSTED_NETWORKS=172.16.0.0/12`
explicitly — every generation trusts exactly the same clients. The compose
network is pinned to `172.30.250.0/24` inside that range; if compose reports
the subnet as taken, bump the third octet in `e2e.sh`.

Demo credentials (`e2e-demo-token`, `OldPass123`, the hard-coded `des_key`)
are throwaway values committed nowhere except this folder's docs. Never reuse
them on a real host.

## Bring it up

```bash
./e2e.sh up        # generates .runtime/, then docker compose up -d
./e2e.sh status
```

First boot takes a minute per DMS instance; wait until `status` shows all
services healthy/running.

The generation set and image pins are environment overrides: `DMS_SPECS`
(`"<n>=<tag>"` pairs; `n` picks host/domain `mailN`/`mN.test`, `tag` the ghcr
image — default `"15=15.1.0 16=16.0.1 17=17.0.0 18=18.1.1"`), `RC_IMAGE`,
`BRIDGE_IMAGE`, `WEBMAIL_PORT`, `BRIDGE_PORT`, `E2E_PASSWORD` (the account
password to verify with). To run the stack against a local bridge build:

```bash
docker build -t dms-password-bridge:dev ../..
BRIDGE_IMAGE=dms-password-bridge:dev ./e2e.sh up
```

## Try it

Log in at `http://127.0.0.1:18090` as `user@m15.test` / `OldPass123`.
**The address suffix selects the server**: `@mNN.test` → DMS NN (the
generated `imap_host` map matches the login domain, no server dropdown
needed).

Settings → Password: set a new password (≥ 8 chars). The bridge verifies the
current password against the DMS owning that domain, then writes the new
`$6$` digest to **all four** `postfix-accounts.cf` files — so after one
change in the UI, the new password works on all four generations.

Same flow via curl (bypasses Roundcube, hits the bridge directly):

```bash
curl -s -X POST http://127.0.0.1:18081/change/e2e-demo-token \
  --data-urlencode user=user@m16.test \
  --data-urlencode curpass=OldPass123 \
  --data-urlencode newpass=NewPassword1
```

## Verify

```bash
./e2e.sh verify
# after a password change, verify with the new one:
E2E_PASSWORD=NewPa…rd1 ./e2e.sh verify
```

Checks `/healthz`, runs `doveadm auth test user@mN.test $E2E_PASSWORD` for
every user on every server (16 combinations with the default spec set) and
asserts all four accounts files are still byte-identical — the fan-out
invariant.

On Linux, if Dovecot rejects writes or the bridge cannot replace
`postfix-accounts.cf`, make `.runtime/dms*/config` writable by the bridge
user (the image runs as `10001:10001`; the compose `user:` pattern in the
root README covers this).

## Tear down

```bash
./e2e.sh down     # keeps state: password changes survive a restart
./e2e.sh reset    # delete .runtime/ and start from pristine next time
```

## Generated layout

```
.runtime/
├── compose.yml                        # generated; edit e2e.sh instead
├── dmsNN/config/{ssl/mail.{crt,key},postfix-accounts.cf}   # one per generation
├── dmsNN/mail/                        # mail store (bind mount)
└── rc/config/roundcubemail/custom.inc.php                  # Roundcube wiring
```

The TLS certs are generated as RSA-2048 on purpose: Go's `crypto/tls`
rejects EC certificates with explicit curve parameters (what DMS self-signs
by default), so a spec-compliant-but-odd EC cert breaks the bridge while
openssl happily accepts it.
