#!/bin/sh
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
set -eu

if [ -x /usr/local/bin/gr8s ]; then
  echo "gr8s: /usr/local/bin/gr8s from install.sh is also present; its units in" >&2
  echo "gr8s: /etc/systemd/system override this package's. Run gr8s-uninstall.sh" >&2
  echo "gr8s: from that installation before using the packaged services." >&2
fi

# A join token in GR8S_EXEC_ARGS reaches the command line, which every local user can
# read in /proc/PID/cmdline. Move it to GR8S_JOIN_TOKEN in the same root-only file,
# before the services restart below (podster-g4nm.22).
migrate_join_token() {
  file=$1
  [ -f "$file" ] || return 0
  grep -q '^GR8S_EXEC_ARGS=.*--token' "$file" || return 0
  args=$(sed -n 's/^GR8S_EXEC_ARGS=//p' "$file" | tail -n 1)
  token= kept=
  set -f
  set -- $args
  set +f
  while [ $# -gt 0 ]; do
    case $1 in
      --token) token=${2-}; [ $# -gt 1 ] && shift ;;
      --token=*) token=${1#--token=} ;;
      *) kept="${kept:+$kept }$1" ;;
    esac
    shift
  done
  case $token in
    ''|*[!A-Za-z0-9._~+/=-]*) echo "gr8s: $file: left --token in place, unrecognised value" >&2; return 0 ;;
  esac
  temporary=$(mktemp "$file.XXXXXX")
  chmod 600 "$temporary"
  grep -v '^GR8S_EXEC_ARGS=\|^GR8S_JOIN_TOKEN=' "$file" > "$temporary" || true
  printf 'GR8S_EXEC_ARGS=%s\nGR8S_JOIN_TOKEN=%s\n' "$kept" "$token" >> "$temporary"
  mv -f "$temporary" "$file"
  echo "gr8s: $file: moved the join token from GR8S_EXEC_ARGS to GR8S_JOIN_TOKEN" >&2
}
for env in /etc/gr8s/agent.env /etc/gr8s/server.env; do
  migrate_join_token "$env"
done

[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
for service in gr8s-server.service gr8s-agent.service gr8s-kms.service; do
  if systemctl is-active --quiet "$service"; then
    systemctl restart "$service" || true
  fi
done
