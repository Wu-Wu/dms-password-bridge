#!/usr/bin/env bash
# Throwaway 4xDMS password-change e2e stack for dms-password-bridge.
#
# Everything lives under .runtime/ (gitignored): TLS certs, DMS configs,
# the generated compose file and Roundcube wiring. Nothing is committed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
RT="$ROOT/.runtime"

usage() {
  cat <<'USAGE'
Usage: ./e2e.sh [up|gen|verify|status|down|reset] [compose-args...]

  up       generate .runtime/ if needed, then docker compose up -d
  gen      (re)generate .runtime/ only
  verify   doveadm logins on every DMS + accounts-file equality
  status   docker compose ps
  down     stop (state kept: password changes survive)
  reset    stop and delete .runtime/ (back to pristine)

Environment overrides:
  DMS_SPECS      "<n>=<tag>..." pairs, one per DMS generation; n picks the
                 host/domain (mailN / mN.test), tag the ghcr image.
                 Default: "15=15.1.0 16=16.0.1 17=17.0.0 18=18.1.1"
  RC_IMAGE       Roundcube image (default ghcr.io/wu-wu/roundcubemail:1.7.7-re2)
  BRIDGE_IMAGE   bridge image (default ghcr.io/wu-wu/dms-password-bridge:latest)
  WEBMAIL_PORT   host port for webmail (default 18090)
  BRIDGE_PORT    host port for the bridge (default 18081)
  E2E_PASSWORD   account password to verify with (default OldPass123)

All defaults are throwaway demo values. Never reuse them on a real host.
USAGE
}

# DMS generations under test. Trusted-network setup differs per generation:
# DMS <=17 spells it PERMIT_DOCKER=network, which hardcodes 172.16.0.0/12;
# DMS >=18 replaced that option with DMS_TRUSTED_NETWORKS (CIDR list), so it
# gets the very same CIDR. The compose subnet below is pinned inside that
# range, so every generation trusts exactly the same clients.
DMS_SPECS="${DMS_SPECS:-15=15.1.0 16=16.0.1 17=17.0.0 18=18.1.1}"
DMS_REPO="ghcr.io/docker-mailserver/docker-mailserver"
DMS_TRUSTED_CIDR="172.16.0.0/12"
COMPOSE_SUBNET="172.30.250.0/24"

RC_IMAGE="${RC_IMAGE:-ghcr.io/wu-wu/roundcubemail:1.7.7-re2}"
BRIDGE_IMAGE="${BRIDGE_IMAGE:-ghcr.io/wu-wu/dms-password-bridge:latest}"
WEBMAIL_PORT="${WEBMAIL_PORT:-18090}"
BRIDGE_PORT="${BRIDGE_PORT:-18081}"
APITOKEN="e2e-demo-token"
E2E_PASSWORD="${E2E_PASSWORD:-OldPass123}"

# sha512-crypt digest of $E2E_PASSWORD (doveadm pw -s SHA512-CRYPT).
# Identical lines in all accounts files is the point of the fan-out.
ACCOUNTS_HASH='$6$bG7eE/2qMD.3jz8Q$k5xN/kLKjVIXsEzXbVni.dSHq5ULAk.XwaEEG8gETwx4EJIJA9BGNpfnFYq8btxJqbL1/ojoidjrGDmWm2Pr2/'

# Split the spec string into parallel arrays: NS=(15 16 ...) TAGS=(...);
# NS also drives users (user@mN.test) and containers (mailN).
read -r -a _SPECS <<< "$DMS_SPECS"
NS=()
TAGS=()
for spec in "${_SPECS[@]}"; do
  NS+=("${spec%%=*}")
  TAGS+=("${spec#*=}")
done

# Per-generation DMS environment, indented for the compose file. The
# trusted-network key and ONE_DIR are the only per-version differences.
dms_env() { # $1 = generation number (e.g. 18)
  printf '      ENABLE_UPDATE_CHECK: "0"\n'
  printf '      SSL_TYPE: manual\n'
  printf '      SSL_CERT_PATH: /tmp/docker-mailserver/ssl/mail.crt\n'
  printf '      SSL_KEY_PATH: /tmp/docker-mailserver/ssl/mail.key\n'
  if (( $1 >= 18 )); then
    printf '      DMS_TRUSTED_NETWORKS: %s\n' "$DMS_TRUSTED_CIDR"
  else
    printf '      ONE_DIR: "1"\n'
    printf '      PERMIT_DOCKER: network\n'
  fi
}

gen() {
  mkdir -p "$RT"

  # One Roundcube imap_host entry and one accounts line per generation.
  local imap_map='' accounts_lines=''
  for n in "${NS[@]}"; do
    imap_map+="    'ssl://mail${n}:993' => ['m${n}.test'],"$'\n'
    accounts_lines+="user@m${n}.test|{SHA512-CRYPT}${ACCOUNTS_HASH}"$'\n'
  done

  for i in "${!NS[@]}"; do
    local n="${NS[$i]}" tag="${TAGS[$i]}"
    mkdir -p "$RT/dms$n/config/ssl" "$RT/dms$n/mail"
    # RSA, not EC: Go's crypto/tls rejects EC certs with explicit curve
    # parameters, which is exactly what DMS generates by default.
    if [ ! -f "$RT/dms$n/config/ssl/mail.key" ]; then
      openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -keyout "$RT/dms$n/config/ssl/mail.key" \
        -out    "$RT/dms$n/config/ssl/mail.crt" \
        -subj "/CN=mail$n.m$n.test" >/dev/null 2>&1
    fi
    {
      printf '# %s for all users; same lines in every file (fan-out).\n' "$E2E_PASSWORD"
      printf '%s' "$accounts_lines"
    } > "$RT/dms$n/config/postfix-accounts.cf"
    printf 'generated dms%s (image tag %s)\n' "$n" "$tag"
  done

  mkdir -p "$RT/rc/config/roundcubemail" "$RT/rc/data"
  local php
  php=$(cat <<'PHP'
<?php
// Server choice by address suffix: Roundcube matches the login domain
// against these maps, so user@m16.test talks to mail16, and so on.
$config['imap_host'] = [
__IMAP_MAP__];
$config['smtp_host'] = 'mail15:25';   // not used by the e2e flow
$config['imap_conn_options'] = [
    'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
];
$config['smtp_conn_options'] = [
    'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
];
$config['mail_domain'] = 'm15.test';  // cosmetic (sender domain display)
$config['des_key'] = 'e2ehardcodeddevkey00000000';

// password plugin -> one bridge serving all DMS instances
$config['password_confirm_current'] = true;
$config['password_minimum_length'] = 8;
$config['password_driver'] = 'httpapi';
$config['password_httpapi_url'] = 'http://bridge:8080/change/__APITOKEN__';
$config['password_httpapi_method'] = 'POST';
// All three field mappings are required: the driver sends nothing for
// unset names, and the bridge answers 400 on missing fields.
$config['password_httpapi_var_user'] = 'user';
$config['password_httpapi_var_curpass'] = 'curpass';
$config['password_httpapi_var_newpass'] = 'newpass';
$config['password_httpapi_expect'] = '/^ok$/i';
PHP
)
  php="${php//__IMAP_MAP__/$imap_map}"
  php="${php//__APITOKEN__/$APITOKEN}"
  printf '%s\n' "$php" > "$RT/rc/config/roundcubemail/custom.inc.php"

  # One plain compose service per DMS generation (no anchors, no merges).
  local services=''
  for i in "${!NS[@]}"; do
    local n="${NS[$i]}" tag="${TAGS[$i]}"
    services+="
  mail${n}:
    image: ${DMS_REPO}:${tag}
    hostname: mail${n}.m${n}.test
    environment:
      domain: m${n}.test
      mail_hostname: mail${n}.m${n}.test
$(dms_env "$n")
    volumes:
      - ./dms${n}/config:/tmp/docker-mailserver
      - ./dms${n}/mail:/var/mail
    networks: [mailnet]
    restart: unless-stopped
"
  done

  local depends='' accounts_files='' by_domain=''
  for n in "${NS[@]}"; do
    depends+="      - mail${n}"$'\n'
    accounts_files+="/cfg${n}/postfix-accounts.cf,"
    by_domain+="m${n}.test=tls://mail${n}:143;"
  done
  accounts_files="${accounts_files%,}"
  by_domain="${by_domain%;}"

  local first="${NS[0]}"
  cat > "$RT/compose.yml" <<EOF
# Generated by e2e.sh; edit e2e.sh, not this file.
services:
${services}
  bridge:
    image: ${BRIDGE_IMAGE}
    environment:
      PWAPI_TOKEN: ${APITOKEN}
      # Fan-out: every change is written to all accounts files, so the
      # files stay identical and a password works on every DMS generation.
      PWAPI_ACCOUNTS_FILE: ${accounts_files}
      # "old password" is verified on the server owning the user's domain.
      PWAPI_IMAP_URL: tls://mail${first}:143
      PWAPI_IMAP_URL_BY_DOMAIN: ${by_domain}
      PWAPI_IMAP_SSL_VERIFY: "0"   # throwaway self-signed certs in this stack
    ports:
      - "127.0.0.1:${BRIDGE_PORT}:8080"
    volumes:
$(for n in "${NS[@]}"; do printf '      - ./dms%s/config:/cfg%s\n' "$n" "$n"; done)
    networks: [mailnet]
    depends_on:
${depends}    restart: unless-stopped

  webmail:
    image: ${RC_IMAGE}
    environment:
      PUID: "1000"
      PGID: "1000"
    volumes:
      - ./rc/config:/config
      - ./rc/data:/data
    ports:
      - "127.0.0.1:${WEBMAIL_PORT}:80"
    networks: [mailnet]
    depends_on:
${depends}    restart: unless-stopped

networks:
  mailnet:
    name: dmspb-e2e
    # Pinned inside DMS_TRUSTED_CIDR so the <=17 PERMIT_DOCKER=network and
    # the v18 DMS_TRUSTED_NETWORKS cover exactly this stack. If compose
    # reports this subnet as taken, bump the third octet here and rerun.
    ipam:
      config:
        - subnet: ${COMPOSE_SUBNET}
EOF
  echo "generated under $RT"
}

compose() { docker compose -p dmspb-e2e -f "$RT/compose.yml" "$@"; }

digest() {  # portable md5
  if command -v md5sum >/dev/null; then md5sum "$1" | cut -d' ' -f1
  else md5 -q "$1"; fi
}

verify() {
  echo "== bridge /healthz"
  curl -fsS "http://127.0.0.1:${BRIDGE_PORT}/healthz"; echo

  echo "== doveadm auth test (expect OK on every line)"
  local failed=0
  for n in "${NS[@]}"; do          # server under test
    for d in "${NS[@]}"; do        # user domain
      printf 'user@m%s.test on mail%s: ' "$d" "$n"
      if docker exec "dmspb-e2e-mail$n-1" doveadm auth test "user@m$d.test" "$E2E_PASSWORD" >/dev/null 2>&1
      then echo OK; else echo FAIL; failed=1; fi
    done
  done

  echo "== accounts files identical (fan-out invariant)"
  local ref ref_digest digest_n
  ref="${NS[0]}"
  ref_digest=$(digest "$RT/dms${ref}/config/postfix-accounts.cf")
  echo "reference dms${ref} ($ref_digest)"
  for n in "${NS[@]}"; do
    digest_n=$(digest "$RT/dms$n/config/postfix-accounts.cf")
    if [ "$digest_n" = "$ref_digest" ]; then echo "dms$n: identical"; else
      echo "dms$n: DIVERGED ($digest_n)"; failed=1; fi
  done
  [ "$failed" -eq 0 ] || exit 1
  echo "== verify: all green"
}

cmd="${1:-up}"; if [ "$#" -gt 0 ]; then shift; fi
case "$cmd" in
  gen)    gen ;;
  up)     [ -f "$RT/compose.yml" ] || gen; compose up -d "$@" ;;
  down)   compose down "$@" ;;
  status) compose ps "$@" ;;
  verify) verify ;;
  reset)  if [ -f "$RT/compose.yml" ]; then compose down -v --remove-orphans || true; fi
          rm -rf "$RT" ;;
  -h|--help|help) usage ;;
  *) usage; exit 2 ;;
esac
