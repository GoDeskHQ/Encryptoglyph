#!/bin/sh
# EG-04: onboard one app: transit KEK eg-kek-<app> (non-exportable, not deletable,
# yearly auto-rotate), policy eg-app-<app> (read its own kv/apps/<app>/*), AppRole
# eg-app-<app>. Needs an eg-operator or root token in BAO_TOKEN. Prints no secrets.
set -eu
BAO=${BAO:-bao}
app=${1:?usage: openbao-add-app.sh <app>}
case "$app" in *[!a-z0-9-]*|-*|"") echo "bad app name" >&2; exit 2 ;; esac
POL_DIR=${POL_DIR:-$(cd "$(dirname "$0")/../deploy/openbao/policies" && pwd)}
if ! $BAO read "transit/keys/eg-kek-$app" >/dev/null 2>&1; then
  $BAO write -f "transit/keys/eg-kek-$app" type=chacha20-poly1305 exportable=false >/dev/null
fi
$BAO write "transit/keys/eg-kek-$app/config" deletion_allowed=false auto_rotate_period=8760h >/dev/null
sed "s/APP/$app/g" "$POL_DIR/app-template.hcl" > "${TMPDIR:-/tmp}/eg-app-$app.hcl"
$BAO policy write "eg-app-$app" "${TMPDIR:-/tmp}/eg-app-$app.hcl" >/dev/null
rm -f "${TMPDIR:-/tmp}/eg-app-$app.hcl"
$BAO write "auth/approle/role/eg-app-$app" token_policies="eg-app-$app" token_ttl=1h token_max_ttl=4h >/dev/null
echo "app $app: transit key eg-kek-$app, policy eg-app-$app, approle eg-app-$app"
