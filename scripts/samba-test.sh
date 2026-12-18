#!/usr/bin/env bash
# Run the live SMB tests (`tests/smb.rs`, module `live`) and the blocking example against throw-away user-mode
# Samba servers on 127.0.0.1.
#
# Instance A (port 4450): signing mandatory; shares `public` (plain) and `secure` (`smb encrypt = required`).
# Instance B (port 4451): signing mandatory and `server smb encrypt = required` for every session.
# Every combination of instance, share and `SMB_ENCRYPT` runs the suite once.
#
# Requires Samba's smbd and pdbedit (Homebrew: `brew install samba`; Debian/Ubuntu: `apt install samba`).
# Extra arguments are passed to `cargo test`. Adapted from simsmb's `scripts/samba-test.sh`.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
smbd=${SMBD:-$(command -v samba-dot-org-smbd || command -v /opt/homebrew/sbin/samba-dot-org-smbd || command -v smbd || command -v /usr/sbin/smbd)}
pdbedit=${PDBEDIT:-$(command -v pdbedit || echo /opt/homebrew/bin/pdbedit)}
if [[ $smbd == /usr/sbin/smbd && $(uname) == Darwin ]]; then
  echo "macOS's own smbd is not Samba; install Samba (brew install samba)" >&2
  exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/cloudset-samba.XXXXXX")
pids=()
cleanup() {
  local status=$?
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  # smbd starts samba-dcerpcd and rpcd_* helpers that outlive it; they all name this run's configuration.
  pkill -f "configfile=$work/" 2>/dev/null || true
  if [[ ${KEEP_SAMBA_LOGS:-0} == 1 ]]; then echo "logs kept in $work" >&2; else rm -rf "$work"; fi
  exit "$status"
}
trap cleanup EXIT

user=$(id -un)
password="cloudset-Pw-$RANDOM-$RANDOM"

start() { # name port extra-global-lines
  local d=$work/$1
  mkdir -p "$d"/{private,lock,state,cache,pid,log,ncalrpc,public/live,secure/live}
  cat >"$d/smb.conf" <<CONF
[global]
  netbios name = CLOUDSET$1
  workgroup = CLOUDSETTEST
  server role = standalone server
  smb ports = $2
  interfaces = 127.0.0.1
  bind interfaces only = yes
  private dir = $d/private
  lock directory = $d/lock
  state directory = $d/state
  cache directory = $d/cache
  pid directory = $d/pid
  ncalrpc dir = $d/ncalrpc
  log file = $d/log/smbd.log
  log level = ${SAMBA_LOG_LEVEL:-1}
  passdb backend = tdbsam:$d/private/passdb.tdb
  server signing = mandatory
  server min protocol = SMB2_02
  server max protocol = SMB3_11
  map to guest = never
  restrict anonymous = 2
  disable netbios = yes
  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes
  # Samba creates directories under a temporary name with mode 000 and renames them into place; macOS (like
  # OpenBSD, Samba bug 15801) refuses renameat(2) on a directory without write permission, failing every mkdir.
  vfs mkdir use tmp name = no
$3
[public]
  path = $d/public
  read only = no
  comment = cloudset public share
[secure]
  path = $d/secure
  read only = no
  smb encrypt = required
  comment = cloudset encrypted share
CONF
  printf '%s\n%s\n' "$password" "$password" | "$pdbedit" -s "$d/smb.conf" -a -u "$user" -t >/dev/null
  "$smbd" -s "$d/smb.conf" --foreground --debug-stdout >"$d/log/stdout" 2>&1 &
  pids+=($!)
  for _ in $(seq 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$2") 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "smbd $1 did not start; log:" >&2
  cat "$d/log/stdout" >&2
  exit 1
}

start A 4450 ""
start B 4451 "  server smb encrypt = required"

export SMB_HOST=127.0.0.1
export SMB_USER=$user
export SMB_PASSWORD=$password
export SMB_DOMAIN=CLOUDSETTEST

cd "$root"
cargo build --all-features --tests --examples --quiet
for port in 4450 4451; do
  for share in public secure; do
    for encrypt in "" 1; do
      echo "== port $port, share $share${encrypt:+, SMB_ENCRYPT=1}" >&2
      if [[ -n $encrypt ]]; then export SMB_ENCRYPT=1; else unset SMB_ENCRYPT; fi
      # Symbolic links for the recursive delete: one to a directory and one to a file outside the deleted tree.
      live=$work/$([[ $port == 4450 ]] && echo A || echo B)/$share/live
      rm -rf "$live/links" "$live/outside"
      mkdir -p "$live/links/sub" "$live/outside"
      echo keep >"$live/outside/keep.txt"
      echo f >"$live/links/sub/f.txt"
      ln -s ../outside "$live/links/linkdir"
      ln -s ../outside/keep.txt "$live/links/linkfile"
      SMB_LINKS=1 SMB_PORT=$port SMB_ROOT=$share/live SMB_SHARE=$share \
        cargo test --all-features --quiet --test smb "$@" -- live:: --include-ignored --test-threads=1
    done
  done
  echo "== port $port, smb_executor" >&2
  SMB_PORT=$port SMB_ROOT= cargo run --all-features --quiet --example smb_executor
  SMB_PORT=$port SMB_ROOT=secure/live cargo run --all-features --quiet --example smb_executor
done
