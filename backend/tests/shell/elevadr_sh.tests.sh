#!/usr/bin/env bash
# Logic tests for elevadr.sh (the Linux setup script). Everything that would install software, need sudo or
# touch Docker is replaced by a mock, so these run anywhere with bash 4+ and python3.
#
# shellcheck disable=SC2329,SC2034,SC2015,SC2012

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$(cd "${HERE}/../../.." && pwd)/elevadr.sh"

# shellcheck disable=SC1090
source "$SCRIPT"
# Keep the real first-run so it can still be tested after the flow tests replace it with a mock.
eval "real_$(declare -f cmd_first_run)"
# The script turns on strict mode and an error trap for itself; the tests handle failures explicitly.
set +e +u +o pipefail
trap - ERR

PASS=0
FAIL=0
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; [[ -n ${LISTENER_PID:-} ]] && kill "$LISTENER_PID" 2> /dev/null' EXIT

check() { # name actual expected
  if [[ "$2" == "$3" ]]; then
    PASS=$((PASS + 1))
    echo "PASS  $1"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL  $1  (got '$2', expected '$3')"
  fi
}

contains() { # name text fragment
  if [[ "$2" == *"$3"* ]]; then
    PASS=$((PASS + 1))
    echo "PASS  $1"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL  $1  (text did not contain '$3')"
  fi
}

# Run a command in a subshell (die/exit must not end the tests); sets OUT and RC.
run() {
  OUT="$("$@" 2>&1)"
  RC=$?
}

echo "--- version helpers"
check "parse: node v-prefix" "$(parse_version 'v22.22.3')" "22.22.3"
check "parse: python banner" "$(parse_version 'Python 3.12.10')" "3.12.10"
check "parse: two parts" "$(parse_version '3.12')" "3.12"
check "parse: garbage" "$(parse_version 'command not found')" ""
check "parse: empty" "$(parse_version '')" ""
version_ge 22.22.3 22.22.3 && r=yes || r=no
check "ge: equal" "$r" "yes"
version_ge 22.22.2 22.22.3 && r=yes || r=no
check "ge: lower patch" "$r" "no"
version_ge 22.100.0 22.22.3 && r=yes || r=no
check "ge: 22.100 is newer than 22.22 (numeric, not text)" "$r" "yes"
version_ge 3.13.1 3.12 && r=yes || r=no
check "ge: python 3.13 >= 3.12" "$r" "yes"
version_ge "" 3.12 && r=yes || r=no
check "ge: empty is never enough" "$r" "no"

echo "--- distro and CPU detection"
distro() { # id id_like
  printf 'ID=%s\nID_LIKE="%s"\n' "$1" "$2" > "$TMP/os-release"
  ELEVADR_OS_RELEASE="$TMP/os-release" detect_distro
  echo "$DISTRO_FAMILY"
}
check "ubuntu -> debian family" "$(distro ubuntu debian)" "debian"
check "debian -> debian family" "$(distro debian '')" "debian"
check "mint -> debian family" "$(distro linuxmint 'ubuntu debian')" "debian"
check "fedora -> rhel family" "$(distro fedora '')" "rhel"
check "rocky -> rhel family" "$(distro rocky 'rhel centos fedora')" "rhel"
check "arch -> other" "$(distro arch '')" "other"
check "alpine -> other" "$(distro alpine '')" "other"
ELEVADR_OS_RELEASE="$TMP/does-not-exist" detect_distro
check "missing os-release -> other" "$DISTRO_FAMILY" "other"
uname() { echo "$FAKE_ARCH"; }
FAKE_ARCH=x86_64
check "node arch x86_64" "$(node_arch)" "x64"
check "uv arch x86_64" "$(uv_arch)" "x86_64"
FAKE_ARCH=aarch64
check "node arch aarch64" "$(node_arch)" "arm64"
check "uv arch aarch64" "$(uv_arch)" "aarch64"
FAKE_ARCH=armv7l
node_arch > /dev/null && r=supported || r=unsupported
check "armv7l is unsupported" "$r" "unsupported"
unset -f uname

echo "--- download checksums"
SUMS="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  node-v22.1.0-linux-x64.tar.gz
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  node-v22.1.0-linux-x64.tar.xz
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  node-v22.1.0-linux-arm64.tar.gz
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  node-v22.1.0-win-x64.zip"
check "picks the x64 .tar.gz" "$(pick_node_tarball "$SUMS" x64)" "node-v22.1.0-linux-x64.tar.gz $(printf 'a%.0s' {1..64})"
check "picks the arm64 .tar.gz" "$(pick_node_tarball "$SUMS" arm64)" "node-v22.1.0-linux-arm64.tar.gz $(printf 'c%.0s' {1..64})"
pick_node_tarball "$SUMS" riscv64 > /dev/null && r=found || r=none
check "no match for another CPU" "$r" "none"
printf 'hello' > "$TMP/file"
check "sha256_of" "$(sha256_of "$TMP/file")" "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
check "uv checksums are 64 hex characters" "$([[ $UV_SHA256_X86_64 =~ ^[0-9a-f]{64}$ && $UV_SHA256_AARCH64 =~ ^[0-9a-f]{64}$ ]] && echo yes || echo no)" "yes"

echo "--- ports"
python3 - "$TMP/port" << 'PY' &
import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(5)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
time.sleep(60)
PY
LISTENER_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [[ -s "$TMP/port" ]] && break
  sleep 0.3
done
LPORT="$(cat "$TMP/port")"
port_open "$LPORT" && r=open || r=closed
check "open port detected" "$r" "open"
wait_port "$LPORT" 3 && r=up || r=down
check "wait_port sees an open port" "$r" "up"
kill "$LISTENER_PID"
wait "$LISTENER_PID" 2> /dev/null
LISTENER_PID=""
start=$SECONDS
wait_port "$LPORT" 2 && r=up || r=down
check "closed port times out" "$r" "down"
check "timeout is about 2 seconds" "$([[ $((SECONDS - start)) -ge 1 && $((SECONDS - start)) -le 5 ]] && echo yes || echo no)" "yes"

echo "--- step confirmation prompts"
is_interactive() { return 0; }
KEYS=()
KEYREADS=0
read_key() {
  KEYREADS=$((KEYREADS + 1))
  REPLY_KEY="${KEYS[0]}"
  KEYS=("${KEYS[@]:1}")
}
YES=0
KEYS=("x")
run confirm_step "Do the thing" "first detail" "second detail"
check "any key continues" "$RC" "0"
contains "shows the title" "$OUT" "NEXT: Do the thing"
contains "shows each detail" "$OUT" "- second detail"
contains "tells the user the keys" "$OUT" "Press any key to continue, or Q to quit"
for k in " " "y" "Enter"; do
  KEYS=("$k")
  run confirm_step "Anything"
  check "key '$k' continues" "$RC" "0"
done
for k in q Q quit; do
  KEYS=("$k")
  run confirm_step "Anything"
  check "'$k' quits" "$RC" "1"
  contains "'$k' says nothing was changed" "$OUT" "Stopped at your request"
done
YES=1
KEYREADS=0
run confirm_step "Unattended step" "still explained"
check "--yes: continues" "$RC" "0"
contains "--yes: step is still described" "$OUT" "NEXT: Unattended step"
check "--yes: no prompt text" "$([[ $OUT == *"any key"* ]] && echo shown || echo hidden)" "hidden"
YES=0
is_interactive() { return 1; }
run confirm_step "Piped input"
check "no terminal and no --yes: refuses" "$RC" "1"
contains "...and explains how to continue" "$OUT" "--yes"

echo "--- component checks (mocked tools)"
PY="$TMP/fakepy"
printf '#!/bin/sh\necho "Python 3.12.4"\n' > "$PY"
chmod +x "$PY"
node() { echo "v22.23.5"; }
docker() {
  case "$1" in
    compose) return "${COMPOSE_RC:-0}" ;;
    info) [[ ${DOCKER_INFO:-ok} == ok ]] && return 0 || {
      echo "${DOCKER_INFO_TEXT:-Cannot connect}" >&2
      return 1
    } ;;
  esac
}
COMPOSE_RC=0
DOCKER_INFO=ok
MISSING=()
check_components > /dev/null
check "nothing missing: empty list" "${#MISSING[@]}" "0"
rm -f "$PY"
check_components > /dev/null
check "python missing is reported" "${MISSING[*]}" "python"
printf '#!/bin/sh\necho "Python 3.11.9"\n' > "$PY"
chmod +x "$PY"
check_components > /dev/null
check "python 3.11 is not enough" "${MISSING[*]}" "python"
printf '#!/bin/sh\necho "Python 3.12.4"\n' > "$PY"
node() { echo "v22.22.2"; }
check_components > /dev/null
check "node 22.22.2 is too old" "${MISSING[*]}" "node"
node() { echo "v24.1.0"; }
run check_components
check "node 24 does not stop the setup" "$RC" "0"
contains "...it says the newer Node is left alone" "$OUT" "left as it is"
check_components > /dev/null
check "...and a private Node 22 is installed instead" "${MISSING[*]}" "node"
unset -f node
have() {
  case "$1" in
    node | docker) return 1 ;;
    *) command -v "$1" > /dev/null 2>&1 ;;
  esac
}
check_components > /dev/null
check "node and docker absent are both reported" "${MISSING[*]}" "node docker"
have() { command -v "$1" > /dev/null 2>&1; }
node() { echo "v22.23.5"; }
COMPOSE_RC=1
run check_components
check "docker without the compose plugin stops with advice" "$RC" "1"
contains "...naming the plugin" "$OUT" "docker compose"
COMPOSE_RC=0
DOCKER_INFO=denied
DOCKER_INFO_TEXT="permission denied while trying to connect to the Docker daemon socket"
check_docker
check "permission problem is detected" "$DOCKER_DENIED" "1"
DOCKER_INFO_TEXT="Cannot connect to the Docker daemon"
check_docker
check "daemon not running is distinct from permission" "$DOCKER_DENIED$DOCKER_RUNNING" "00"
DOCKER_INFO=ok

echo "--- docker permission"
GROUP_MEMBER=0
in_docker_group() { [[ $GROUP_MEMBER -eq 1 ]]; }
GETENT_RC=0
getent() { return "$GETENT_RC"; }
sg() { :; }
have() { [[ $1 == sg ]] || command -v "$1" > /dev/null 2>&1; }
as_root() { ev "root:$*"; }
confirm_step() { ev "prompt:$1"; }
exec() { ev "exec:$*"; }
ev() { echo "$*" >> "$TMP/dockerperm.events"; }
EUID_REAL=$EUID
rm -f "$TMP/dockerperm.events"
GROUP_MEMBER=0
reexec_with_docker_group > /dev/null 2>&1
check "not in the group: asks first" "$(sed -n 1p "$TMP/dockerperm.events" 2> /dev/null)" "prompt:Allow your account to use Docker"
contains "...then adds the account" "$(sed -n 2p "$TMP/dockerperm.events" 2> /dev/null)" "root:usermod -aG docker"
contains "...then continues under the group" "$(sed -n 3p "$TMP/dockerperm.events" 2> /dev/null)" "exec:sg docker"
rm -f "$TMP/dockerperm.events"
GROUP_MEMBER=1
reexec_with_docker_group > /dev/null 2>&1
check "already in the group: no prompt, no change" "$(grep -c -E 'prompt|root' "$TMP/dockerperm.events" || true)" "0"
contains "...just continues under the group" "$(cat "$TMP/dockerperm.events")" "exec:sg docker"
rm -f "$TMP/dockerperm.events"
GROUP_MEMBER=0
ELEVADR_IN_DOCKER_GROUP=1 reexec_with_docker_group > /dev/null 2>&1
check "second attempt does not loop" "$([[ -e $TMP/dockerperm.events ]] && echo acted || echo stopped)" "stopped"
rm -f "$TMP/dockerperm.events"
GROUP_MEMBER=0
GETENT_RC=2
reexec_with_docker_group > /dev/null 2>&1
check "group missing: creates it first" "$(sed -n 2p "$TMP/dockerperm.events" 2> /dev/null)" "root:groupadd docker"
contains "...then adds the account" "$(sed -n 3p "$TMP/dockerperm.events" 2> /dev/null)" "usermod -aG docker"
GETENT_RC=0
rm -f "$TMP/dockerperm.events"
ELEVADR_IN_DOCKER_GROUP=1 reexec_with_docker_group > /dev/null 2>&1
contains "a failed retry says why" "$DOCKER_PERMISSION_WHY" "already retried"
have() { [[ $1 != sg ]] && command -v "$1" > /dev/null 2>&1; }
reexec_with_docker_group > /dev/null 2>&1
contains "no sg says why" "$DOCKER_PERMISSION_WHY" "'sg' command"
have() { [[ $1 == sg ]] || command -v "$1" > /dev/null 2>&1; }
as_root() { return 1; }
reexec_with_docker_group > /dev/null 2>&1
contains "a failed usermod says why" "$DOCKER_PERMISSION_WHY" "failed"
ORIGINAL_DIE="$(declare -f die)"
die() {
  printf '%s\n' "$*"
  return 1
}
DOCKER_PERMISSION_WHY="the test reason"
OUT="$(die_docker_permission)"
contains "the stop message includes the reason" "$OUT" "(the test reason)"
contains "...and what the system reports" "$OUT" "Docker socket"
eval "$ORIGINAL_DIE"
unset -f exec getent sg in_docker_group
have() { command -v "$1" > /dev/null 2>&1; }

echo "--- docker socket owned by the wrong group"
DOCKER_SOCKET="$TMP/fake-docker.sock"
python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])" "$DOCKER_SOCKET"
STAT_GROUP=root
stat() { echo "$STAT_GROUP"; }
sleep() { :; }
GETENT_RC=0
getent() { return "$GETENT_RC"; }
have() { [[ $1 == systemctl ]] || command -v "$1" > /dev/null 2>&1; }
confirm_step() { ev "prompt:$1"; }
as_root() { ev "root:$*"; }
ev() { echo "$*" >> "$TMP/socket.events"; }
rm -f "$TMP/socket.events"
fix_docker_socket_group > /dev/null 2>&1
check "root-owned socket: asks first" "$(sed -n 1p "$TMP/socket.events")" "prompt:Fix who may use Docker"
check "...restarts the socket then the service" "$(sed -n 2,3p "$TMP/socket.events" | tr '\n' '|')" "root:systemctl restart docker.socket|root:systemctl restart docker|"
check "...and hands the socket over when the restart did not" "$(sed -n 4,5p "$TMP/socket.events" | tr '\n' '|')" "root:chgrp docker $DOCKER_SOCKET|root:chmod 660 $DOCKER_SOCKET|"
rm -f "$TMP/socket.events"
stat() {
  if [[ -e $TMP/restarted ]]; then echo docker; else echo root; fi
}
as_root() {
  ev "root:$*"
  [[ $* == "systemctl restart docker" ]] && touch "$TMP/restarted"
  return 0
}
fix_docker_socket_group > /dev/null 2>&1
check "a restart that fixes it needs no chgrp" "$(grep -c chgrp "$TMP/socket.events" || true)" "0"
rm -f "$TMP/socket.events" "$TMP/restarted"
GETENT_RC=2
stat() { echo root; }
as_root() { ev "root:$*"; }
fix_docker_socket_group > /dev/null 2>&1
contains "a missing docker group is created first" "$(sed -n 2p "$TMP/socket.events")" "root:groupadd docker"
GETENT_RC=0
rm -f "$TMP/socket.events"
STAT_GROUP=docker
stat() { echo docker; }
fix_docker_socket_group > /dev/null 2>&1
check "socket already in the docker group: left alone" "$?" "1"
check "...with no prompt and no change" "$([[ -e $TMP/socket.events ]] && echo acted || echo none)" "none"
rm -f "$DOCKER_SOCKET"
fix_docker_socket_group > /dev/null 2>&1
check "no socket at all: not our problem" "$?" "1"
unset -f stat sleep getent
have() { command -v "$1" > /dev/null 2>&1; }

echo "--- system certificates"
unset UV_SYSTEM_CERTS UV_NATIVE_TLS NODE_OPTIONS
use_system_certificates
check "uv is told to use the system certificate store" "$UV_SYSTEM_CERTS$UV_NATIVE_TLS" "11"
check "node is told to use it too" "$NODE_OPTIONS" "--use-system-ca"
use_system_certificates
check "calling it twice does not repeat the option" "$NODE_OPTIONS" "--use-system-ca"
NODE_OPTIONS="--max-old-space-size=4096"
use_system_certificates
check "existing node options are kept" "$NODE_OPTIONS" "--max-old-space-size=4096 --use-system-ca"
UV_SYSTEM_CERTS=0
use_system_certificates
check "a choice the user already made is respected" "$UV_SYSTEM_CERTS" "0"
unset UV_SYSTEM_CERTS UV_NATIVE_TLS NODE_OPTIONS
contains "the failure advice names the certificate fix" "$CERTIFICATE_HELP" "update-ca-certificates"

echo "--- mongodb failure explanation"
printf 'flags\t: fpu sse2 avx avx2\n' > "$TMP/cpu_avx"
printf 'flags\t: fpu sse2 sse4_2\n' > "$TMP/cpu_noavx"
CPUINFO_FILE="$TMP/cpu_avx"
check "avx in the CPU flags is detected" "$(cpu_has_avx && echo yes || echo no)" "yes"
CPUINFO_FILE="$TMP/cpu_noavx"
check "a CPU without avx is detected" "$(cpu_has_avx && echo yes || echo no)" "no"
docker() {
  [[ $1 == logs ]] && echo "mongod: Illegal instruction"
  return 0
}
OUT="$(explain_mongodb_failure 2>&1)"
contains "the container's own log is shown" "$OUT" "Illegal instruction"
contains "a missing avx is explained for virtual machines" "$OUT" "set the CPU type to 'host'"
CPUINFO_FILE="$TMP/cpu_avx"
OUT="$(explain_mongodb_failure 2>&1)"
check "with avx there is no avx advice" "$(grep -c "AVX" <<< "$OUT" || true)" "0"
CPUINFO_FILE="$TMP/missing"
OUT="$(explain_mongodb_failure 2>&1)"
check "an unreadable cpuinfo gives no guess" "$(grep -c "AVX" <<< "$OUT" || true)" "0"
unset -f docker
CPUINFO_FILE="/proc/cpuinfo"

echo "--- mongodb start blocked by no-new-privileges"
COMPAT_FLAG="$TMP/compat-flag"
rm -f "$COMPAT_FLAG"
LOG_TEXT="exec /usr/local/bin/docker-entrypoint: operation not permitted"
docker() {
  case "$1" in
    logs) echo "$LOG_TEXT" ;;
    compose)
      shift
      echo "$*"
      ;;
  esac
}
check "the 'operation not permitted' log is recognised" "$(mongodb_blocked_by_no_new_privileges && echo yes || echo no)" "yes"
LOG_TEXT="mongod: some other problem"
check "any other log is not" "$(mongodb_blocked_by_no_new_privileges && echo yes || echo no)" "no"
LOG_TEXT="exec /usr/local/bin/docker-entrypoint: operation not permitted"
ENV_FILE="$TMP/env"
check "without the choice, compose uses the normal file only" "$(compose ps | grep -c compat || true)" "0"
: > "$COMPAT_FLAG"
contains "with the choice, compose adds the compatibility file" "$(compose ps)" "docker-compose.mongodb.compat.yml"
check "once chosen, the same log is not offered again" "$(mongodb_blocked_by_no_new_privileges && echo yes || echo no)" "no"
rm -f "$COMPAT_FLAG"
CONFIRMED=""
confirm_step() { CONFIRMED="$1"; }
offer_mongodb_compat > /dev/null
check "the offer asks first" "$CONFIRMED" "Start MongoDB without Docker's 'no-new-privileges' setting"
check "...and remembers the choice" "$([[ -f $COMPAT_FLAG ]] && echo saved || echo missing)" "saved"
rm -f "$COMPAT_FLAG"
unset -f docker
ENV_FILE="$TMP/unused"

echo "--- stale secrets"
ENV_FILE="$TMP/env"
echo "SECRET=1" > "$ENV_FILE"
CONFIRMED=""
confirm_step() { CONFIRMED="$1"; }
docker() { [[ $1 == volume ]] && return "${VOLUME_RC:-1}"; }
VOLUME_RC=1
remove_stale_secrets > /dev/null
check "no database volume: old secrets removed" "$([[ -f $ENV_FILE ]] && echo kept || echo removed)" "removed"
check "asked before deleting" "$CONFIRMED" "Remove the old secrets file"
echo "SECRET=1" > "$ENV_FILE"
CONFIRMED=""
VOLUME_RC=0
remove_stale_secrets > /dev/null
check "database exists: secrets kept" "$([[ -f $ENV_FILE ]] && echo kept || echo removed)" "kept"
check "no question when nothing is deleted" "$CONFIRMED" ""
rm -f "$ENV_FILE"
remove_stale_secrets > /dev/null
check "no env file: no error" "$?" "0"
unset -f docker confirm_step

echo "--- stopping services"
RUN_DIR="$TMP/run"
mkdir -p "$RUN_DIR"
setsid python3 -c "import time; time.sleep(300)" backend &
OURS=$!
echo "$OURS" > "$RUN_DIR/backend.pid"
setsid sleep 300 &
VICTIM=$!
echo "$VICTIM" > "$RUN_DIR/frontend.pid"
sleep 0.5
stop_services > /dev/null
sleep 0.3
kill -0 "$OURS" 2> /dev/null && r=alive || r=stopped
check "eleVADR's own process is stopped" "$r" "stopped"
kill -0 "$VICTIM" 2> /dev/null && r=alive || r=stopped
check "an unrelated process behind a stale pid file is left alone" "$r" "alive"
check "pid files are removed" "$(ls "$RUN_DIR"/*.pid 2> /dev/null | wc -l | tr -d ' ')" "0"
kill "$VICTIM" 2> /dev/null
wait "$VICTIM" 2> /dev/null
echo "not-a-number" > "$RUN_DIR/backend.pid"
stop_services > /dev/null
check "a corrupt pid file does not break stop" "$?" "0"

echo "--- guided setup flow (every action mocked)"
YES=0
CHECK_ONLY=0
NO_START=0
NO_BROWSER=1
MISSING_NEXT=()
ev() { echo "$1" >> "$TMP/events"; }
confirm_step() { ev "prompt:$1"; }
check_components() {
  MISSING=("${MISSING_NEXT[@]}")
  ev "checked"
}
install_components() { ev "install:$*"; }
ensure_docker_running() { ev "docker-running"; }
remove_stale_secrets() { ev "stale-secrets"; }
cmd_first_run() { ev "first-run"; }
cmd_prepare_zeek() {
  ev "zeek"
  return "${ZEEK_RC:-0}"
}
cmd_start() { ev "start"; }
wait_for_app() { ev "wait"; }
open_browser() { ev "browser"; }
use_local_tools() { :; }
warn_if_synced_folder() { :; }
ZEEK_RC=0

has_event() { printf '%s\n' "${SETUP_LOG[@]}" | grep -qx -- "$1"; }
# Each flow runs in a subshell (the script's die() exits); events are read back from a file.
flow_log() {
  : > "$TMP/events"
  (cmd_setup) > "$TMP/flow.out" 2>&1
  RC=$?
  OUT="$(cat "$TMP/flow.out")"
  mapfile -t SETUP_LOG < "$TMP/events"
}

MISSING_NEXT=()
flow_log
check "setup completes when nothing is missing" "$RC" "0"
check "every step is announced before it runs" "$(
  IFS='|'
  echo "${SETUP_LOG[*]}"
)" \
  "prompt:Check this computer|checked|prompt:Make sure Docker is running|docker-running|stale-secrets|prompt:Set up eleVADR (first-run)|first-run|prompt:Download the Zeek packet analyzer|zeek|prompt:Start eleVADR|start|wait|browser"
contains "ends with the sign-in advice" "$OUT" "ALL DONE"

MISSING_NEXT=(node docker)
check_components() {
  if grep -q "^install:" "$TMP/events"; then MISSING=(); else MISSING=("${MISSING_NEXT[@]}"); fi
  ev "checked"
}
flow_log
check "missing components are installed after a prompt" "$RC" "0"
log="$(
  IFS='|'
  echo "${SETUP_LOG[*]}"
)"
contains "install is announced first" "$log" "prompt:Install what is missing|install:node docker"

check_components() {
  MISSING=(python)
  ev "checked"
}
flow_log
check "install that does not take effect stops" "$RC" "1"
contains "...naming what is still missing" "$OUT" "Still missing after installing: python"
MISSING_NEXT=()
check_components() {
  MISSING=("${MISSING_NEXT[@]}")
  ev "checked"
}

ZEEK_RC=1
flow_log
check "a Zeek pre-download failure is not fatal" "$RC" "0"
contains "...but is mentioned" "$OUT" "Could not pre-download Zeek"
ZEEK_RC=0

NO_START=1
flow_log
check "--no-start completes" "$RC" "0"
check "--no-start never starts the app" "$(has_event start && echo started || echo not-started)" "not-started"
NO_START=0

CHECK_ONLY=1
MISSING_NEXT=(docker)
flow_log
check "--check-only completes" "$RC" "0"
check "--check-only announces and checks only" "$(
  IFS='|'
  echo "${SETUP_LOG[*]}"
)" "prompt:Check this computer|checked"
contains "--check-only lists what is missing" "$OUT" "Missing: docker"
CHECK_ONLY=0
MISSING_NEXT=()

confirm_step() {
  ev "prompt:$1"
  [[ $1 == "Set up eleVADR (first-run)" ]] && die "Stopped at your request."
}
flow_log
check "quitting at a prompt stops with an error" "$RC" "1"
check "earlier steps ran" "$(has_event stale-secrets && echo yes || echo no)" "yes"
check "the quit step and everything after did not run" "$(has_event first-run || has_event zeek || has_event start && echo ran || echo stopped)" "stopped"
confirm_step() {
  ev "prompt:$1"
  die "Stopped at your request."
}
flow_log
check "quitting the very first prompt does nothing at all" "$(
  IFS='|'
  echo "${SETUP_LOG[*]}"
)" "prompt:Check this computer"
confirm_step() { ev "prompt:$1"; }

uname() { echo Darwin; }
flow_log
check "refuses on a non-Linux system" "$RC" "1"
contains "...pointing Windows users to the .bat" "$OUT" "Setup_eleVADR.bat"
unset -f uname

echo "--- command line"
cmd_setup() { echo "yes=$YES check=$CHECK_ONLY nostart=$NO_START nobrowser=$NO_BROWSER"; }
YES=0
CHECK_ONLY=0
NO_START=0
NO_BROWSER=0
main setup --yes --check-only --no-start --no-browser > "$TMP/main.out" 2>&1
check "options reach the setup" "$(cat "$TMP/main.out")" "yes=1 check=1 nostart=1 nobrowser=1"
run main setup --bogus
check "unknown option is refused" "$RC" "1"
run main bogus-command
check "unknown command is refused" "$RC" "1"
run main help
contains "help lists the commands" "$OUT" "create-user NAME"
PY="$TMP/does-not-exist"
run real_cmd_first_run
check "first-run without the Python environment explains how to set up" "$RC" "1"
contains "...pointing at setup" "$OUT" "bash elevadr.sh setup"

echo
echo "RESULT: ${PASS} passed, ${FAIL} failed"
[[ $FAIL -eq 0 ]]
