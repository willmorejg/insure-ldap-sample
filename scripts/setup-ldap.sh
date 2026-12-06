#!/usr/bin/env bash
# Registers the sample in the sf-ldap-sync directory, as the rootdn: the OAuth client cn=insure-sample, the
# demo members demo.member1 and demo.member2, the tester feature (cn=tester under ou=features) and the demo tester
# demo.tester. Re-running replaces the client and the demo users (and resets their passwords); the tester feature
# is added only when missing, so grants of it made by hand are kept.
#
#   scripts/setup-ldap.sh            add or replace
#   scripts/setup-ldap.sh --remove   delete them again, the tester feature too (refint drops every grant of it)
#
# Reads SAMPLE_CLIENT_SECRET and DEMO_MEMBER_PASSWORD (also the demo tester's) from this project's .env, and
# LDAP_ADMIN_PASSWORD from sf-ldap-sync's .env (SF_LDAP_SYNC_DIR, default ../sf-ldap-sync). Secrets go to ldapadd
# on stdin and through the environment, never on a command line or in a file, and are never printed.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
sf_dir=${SF_LDAP_SYNC_DIR:-$here/../sf-ldap-sync}
container=${LDAP_CONTAINER:-sf-ldap-sync_openldap_1}
base=dc=acmeinsurance,dc=com
dns=(
  "cn=insure-sample,ou=oauth-clients,ou=services,$base"
  "uid=demo.member1,ou=members,ou=people,$base"
  "uid=demo.member2,ou=members,ou=people,$base"
  "uid=demo.tester,ou=other,ou=people,$base"
)
feature="cn=tester,ou=features,$base"

# One variable from a .env file, without sourcing the rest of it.
env_value() {
  local line
  line=$(grep -E "^$2=" "$1" 2>/dev/null | tail -n 1) || true
  line=${line#*=}
  line=${line%\"}; line=${line#\"}; line=${line%\'}; line=${line#\'}
  printf '%s' "$line"
}

admin_pw=${LDAP_ADMIN_PASSWORD:-$(env_value "$sf_dir/.env" LDAP_ADMIN_PASSWORD)}
[ -n "$admin_pw" ] || { echo "LDAP_ADMIN_PASSWORD is neither set nor in $sf_dir/.env" >&2; exit 1; }
podman container exists "$container" && [ "$(podman inspect -f '{{.State.Running}}' "$container")" = true ] \
  || { echo "$container is not running (start sf-ldap-sync with podman-compose up -d)" >&2; exit 1; }

ldap() { # tool, args...: runs an ldap tool as the rootdn in the openldap container
  local tool=$1; shift
  P=$admin_pw podman exec -i -e P "$container" sh -c \
    "$tool -x -H ldap://localhost:1389 -D cn=admin,$base -w \"\$P\" \"\$@\"" "$tool" "$@"
}

remove() {
  local dn rc
  for dn in "${dns[@]}"; do
    rc=0; ldap ldapdelete "$dn" 2>/dev/null || rc=$?
    case $rc in
      0) echo "removed  $dn" ;;
      32) ;; # no such object
      *) echo "could not remove $dn (ldapdelete exit $rc)" >&2; exit 1 ;;
    esac
  done
}

if [ "${1:-}" = "--remove" ]; then
  remove
  dns=("$feature")
  remove
  exit 0
fi

secret=${SAMPLE_CLIENT_SECRET:-$(env_value "$here/.env" SAMPLE_CLIENT_SECRET)}
member_pw=${DEMO_MEMBER_PASSWORD:-$(env_value "$here/.env" DEMO_MEMBER_PASSWORD)}
[ ${#secret} -ge 32 ] || { echo "SAMPLE_CLIENT_SECRET in .env must be at least 32 characters" >&2; exit 1; }
[ ${#member_pw} -ge 12 ] || { echo "DEMO_MEMBER_PASSWORD in .env must be at least 12 characters" >&2; exit 1; }
case "$secret$member_pw" in
  *$'\n'*) echo "secrets must be one line" >&2; exit 1 ;;
esac

# Literal replacement: bash 5.2 would otherwise treat & in the replacement as the match.
shopt -u patsub_replacement 2>/dev/null || true
client=$(<"$here/ldap/insure-sample-client.ldif")
members=$(<"$here/ldap/demo-members.ldif")
tester=$(<"$here/ldap/demo-tester.ldif")
client=${client//__SAMPLE_CLIENT_SECRET__/$secret}
members=${members//__DEMO_MEMBER_PASSWORD__/$member_pw}
tester=${tester//__DEMO_MEMBER_PASSWORD__/$member_pw}

remove
printf '%s\n' "$client" | ldap ldapadd >/dev/null && echo "added    ${dns[0]}"
printf '%s\n' "$members" | ldap ldapadd >/dev/null && echo "added    ${dns[1]}" && echo "added    ${dns[2]}"
rc=0; ldap ldapadd <"$here/ldap/tester-feature.ldif" >/dev/null 2>&1 || rc=$?
case $rc in
  0) echo "added    $feature" ;;
  68) echo "kept     $feature (already there)" ;; # already exists
  *) echo "could not add $feature (ldapadd exit $rc)" >&2; exit 1 ;;
esac
printf '%s\n' "$tester" | ldap ldapadd >/dev/null && echo "added    ${dns[3]}"
echo "Sign in to the sample as demo.member1 or demo.member2, or as demo.tester to maintain the policies"
echo "(/manage), with DEMO_MEMBER_PASSWORD."
