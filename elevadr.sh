#!/usr/bin/env bash
# eleVADR on Linux: guided setup plus the day-to-day commands.
#
#   bash elevadr.sh                  guided setup (same as "setup"); asks before each step
#   bash elevadr.sh setup [options]  options: --yes  --check-only  --no-start  --no-browser
#   bash elevadr.sh start | stop | status
#   bash elevadr.sh create-user NAME [--role admin|analyst|read_only] [--email ADDRESS]
#   bash elevadr.sh first-run | prepare-zeek | check | db-start | db-stop | help
#
# Python 3.12 and Node.js 22 are installed inside this folder (.venv and .tools), so they need no admin
# rights and do not touch the system. Only Docker Engine needs administrator rights (sudo).
#
# Linux uses these commands instead of the Windows .bat files; the app itself is the same.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${ROOT}/.tools"
VENV="${ROOT}/.venv"
RUN_DIR="${ROOT}/.elevadr-run"
ENV_FILE="${ROOT}/.elevadr-platform.env"
COMPOSE_FILE="${ROOT}/docker-compose.mongodb.yml"
COMPAT_COMPOSE_FILE="${ROOT}/docker-compose.mongodb.compat.yml"
COMPAT_FLAG="${ROOT}/.elevadr-no-new-privileges-off"
PY="${VENV}/bin/python"

PY_VERSION="3.12"
NODE_MAJOR=22
MIN_NODE="22.22.3"
# uv supplies Python 3.12 without admin rights. Pinned release; each download is checked against its checksum.
UV_VERSION="0.13.13"
UV_SHA256_X86_64="f5721ccf97321af0b405ca7d615a830a332848e3dfb293bcd93e95c829ab37a9"
UV_SHA256_AARCH64="0fde2c32458c8679c6abfd391a99a3c313527d777859ac2331aa9882bff0aa9e"
DOCKER_VOLUME="elevadr-mongodb-data"
BACKEND_PORT=8765
FRONTEND_PORT=5173
ZEEK_IMAGE="${ELEVADR_ZEEK_DOCKER_IMAGE:-zeek/zeek:9.0.0}"
DOCKER_WAIT_SECONDS=120

YES=0
CHECK_ONLY=0
NO_START=0
NO_BROWSER=0
ORIGINAL_ARGS=("$@")
MISSING=()

# ------------------------------------------------------------------------------------------------
# Output and prompts
# ------------------------------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_CYAN=$'\033[36m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_OFF=$'\033[0m'
else
  C_CYAN=""
  C_GREEN=""
  C_YELLOW=""
  C_RED=""
  C_OFF=""
fi

step() { printf '\n%s=== %s%s\n' "$C_CYAN" "$1" "$C_OFF"; }
ok() { printf '  %s[OK]%s   %s\n' "$C_GREEN" "$C_OFF" "$1"; }
note() { printf '  %s[NOTE]%s %s\n' "$C_YELLOW" "$C_OFF" "$1"; }
info() { printf '  %s\n' "$1"; }

die() {
  printf '\n  %sSETUP STOPPED%s\n  %s\n' "$C_RED" "$C_OFF" "$1" >&2
  exit 1
}

on_error() {
  printf '\n  %sSETUP STOPPED%s\n  Unexpected error near line %s of elevadr.sh. The messages above show the command that failed.\n' \
    "$C_RED" "$C_OFF" "$1" >&2
}
trap 'on_error $LINENO' ERR

is_interactive() { [[ -t 0 ]]; }

# Reads one key press into REPLY_KEY (a typed line when input is not a keyboard).
read_key() {
  REPLY_KEY=""
  if [[ -t 0 ]]; then
    IFS= read -r -n 1 -s REPLY_KEY || true
    printf '\n'
  else
    IFS= read -r REPLY_KEY || true
  fi
}

# Says what the next step will do, then waits for a key press. Q quits; any other key continues.
confirm_step() {
  local title="$1"
  shift
  local detail
  printf '\n  NEXT: %s\n' "$title"
  for detail in "$@"; do
    printf '    - %s\n' "$detail"
  done
  if [[ $YES -eq 1 ]]; then
    return 0
  fi
  if ! is_interactive; then
    die "This needs a terminal so it can ask before each step. Run it in a terminal, or add --yes to skip the questions."
  fi
  printf '  %sPress any key to continue, or Q to quit... %s' "$C_YELLOW" "$C_OFF"
  read_key
  if [[ $REPLY_KEY == [qQ]* ]]; then
    die "Stopped at your request. Nothing further was changed. Run this again any time to continue where it left off."
  fi
}

# ------------------------------------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------------------------------------
have() { command -v "$1" > /dev/null 2>&1; }

# Prints the first version number (for example 22.22.3) found in the text, or nothing.
parse_version() {
  { grep -Eo '[0-9]+\.[0-9]+(\.[0-9]+)?' <<< "$1" || true; } | head -n 1
}

# True when $1 >= $2 (both dotted version numbers).
version_ge() {
  [[ -n ${1:-} ]] || return 1
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" == "$2" ]]
}

as_root() {
  if [[ $EUID -eq 0 ]]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    die "Administrator rights are needed for this step, but 'sudo' is not installed. Ask an administrator to install Docker Engine, then run this again."
  fi
}

download() {
  local url="$1" dest="$2"
  info "Downloading ${url}"
  if have curl; then
    curl -fsSL --retry 3 -o "$dest" "$url"
  elif have wget; then
    wget -q -O "$dest" "$url"
  else
    die "Neither curl nor wget is installed. Install one (for example: sudo apt install curl), then run this again."
  fi
}

sha256_of() { sha256sum "$1" | cut -d ' ' -f 1; }

# Sets DISTRO_ID and DISTRO_FAMILY (debian, rhel or other) from os-release.
detect_distro() {
  local file="${ELEVADR_OS_RELEASE:-/etc/os-release}" id="" like=""
  if [[ -r $file ]]; then
    id="$(
      # shellcheck disable=SC1090
      . "$file"
      printf '%s' "${ID:-}"
    )"
    like="$(
      # shellcheck disable=SC1090
      . "$file"
      printf '%s' "${ID_LIKE:-}"
    )"
  fi
  DISTRO_ID="$id"
  case " ${id} ${like} " in
    *" debian "* | *" ubuntu "*) DISTRO_FAMILY="debian" ;;
    *" rhel "* | *" fedora "* | *" centos "*) DISTRO_FAMILY="rhel" ;;
    *) DISTRO_FAMILY="other" ;;
  esac
}

# Prints the CPU name used in Node.js download names (x64 or arm64); fails on other CPUs.
node_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) printf 'x64' ;;
    aarch64 | arm64) printf 'arm64' ;;
    *) return 1 ;;
  esac
}

uv_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) printf 'x86_64' ;;
    aarch64 | arm64) printf 'aarch64' ;;
    *) return 1 ;;
  esac
}

use_local_tools() {
  local dir
  for dir in "${TOOLS}/node/bin" "${TOOLS}/bin"; do
    if [[ -d $dir ]]; then
      case ":${PATH}:" in
        *":${dir}:"*) ;;
        *) PATH="${dir}:${PATH}" ;;
      esac
    fi
  done
  export PATH
}

port_open() { (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null; }

wait_port() {
  local port="$1" seconds="$2" i
  for ((i = 0; i < seconds; i++)); do
    if port_open "$port"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# ------------------------------------------------------------------------------------------------
# What is installed?
# ------------------------------------------------------------------------------------------------
check_python() {
  PY_OK=0
  PY_FOUND=""
  if [[ -x $PY ]]; then
    PY_FOUND="$(parse_version "$("$PY" --version 2>&1 || true)")"
    if version_ge "$PY_FOUND" "$PY_VERSION"; then
      PY_OK=1
    fi
  fi
}

check_node() {
  NODE_OK=0
  NODE_TOO_NEW=0
  NODE_FOUND=""
  if have node; then
    NODE_FOUND="$(parse_version "$(node --version 2>&1 || true)")"
    if [[ -n $NODE_FOUND ]]; then
      if [[ ${NODE_FOUND%%.*} -gt $NODE_MAJOR ]]; then
        NODE_TOO_NEW=1
      elif [[ ${NODE_FOUND%%.*} -eq $NODE_MAJOR ]] && version_ge "$NODE_FOUND" "$MIN_NODE"; then
        NODE_OK=1
      fi
    fi
  fi
}

# Sets DOCKER_INSTALLED, COMPOSE_OK, DOCKER_RUNNING and DOCKER_DENIED (running but not allowed to use it).
check_docker() {
  DOCKER_INSTALLED=0
  COMPOSE_OK=0
  DOCKER_RUNNING=0
  DOCKER_DENIED=0
  local out
  if have docker; then
    DOCKER_INSTALLED=1
    if docker compose version > /dev/null 2>&1; then
      COMPOSE_OK=1
    fi
    if out="$(docker info 2>&1)"; then
      DOCKER_RUNNING=1
    elif grep -qi 'permission denied' <<< "$out"; then
      DOCKER_DENIED=1
    fi
  fi
}

# Fills MISSING with: python, node, docker.
check_components() {
  MISSING=()
  check_python
  check_node
  check_docker
  if [[ $PY_OK -eq 1 ]]; then
    ok "Python ${PY_FOUND} (in .venv)"
  else
    note "Python ${PY_VERSION} for eleVADR is not set up yet"
    MISSING+=("python")
  fi
  if [[ $NODE_OK -eq 1 ]]; then
    ok "Node.js ${NODE_FOUND}"
  elif [[ $NODE_TOO_NEW -eq 1 ]]; then
    # Leave the newer Node alone: eleVADR gets its own Node 22 in .tools/node, which is put first on PATH.
    note "Node.js ${NODE_FOUND} is installed, but eleVADR needs the Node ${NODE_MAJOR} line (23 and later are rejected). Your Node.js is left as it is; eleVADR will use its own Node.js ${NODE_MAJOR}"
    MISSING+=("node")
  else
    note "Node.js ${NODE_MAJOR} (${MIN_NODE} or newer) is missing"
    MISSING+=("node")
  fi
  if [[ $DOCKER_INSTALLED -eq 1 && $COMPOSE_OK -eq 1 ]]; then
    ok "Docker with the compose plugin is installed"
  elif [[ $DOCKER_INSTALLED -eq 1 ]]; then
    die "Docker is installed but the 'docker compose' plugin is missing. Install it (package docker-compose-plugin from Docker's repository, or docker-compose-v2 on Ubuntu), then run this again."
  else
    note "Docker Engine is missing"
    MISSING+=("docker")
  fi
}

# ------------------------------------------------------------------------------------------------
# Installers
# ------------------------------------------------------------------------------------------------
ensure_uv() {
  if [[ -x "${TOOLS}/bin/uv" ]]; then
    UV_BIN="${TOOLS}/bin/uv"
    return 0
  fi
  if have uv; then
    UV_BIN="$(command -v uv)"
    return 0
  fi
  local arch sha tmp
  arch="$(uv_arch)" || die "This CPU ($(uname -m)) is not supported by the automatic Python install. Install Python ${PY_VERSION} yourself and create ${VENV} with it."
  if [[ $arch == "x86_64" ]]; then sha="$UV_SHA256_X86_64"; else sha="$UV_SHA256_AARCH64"; fi
  tmp="$(mktemp -d)"
  download "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${arch}-unknown-linux-gnu.tar.gz" "${tmp}/uv.tar.gz"
  if [[ "$(sha256_of "${tmp}/uv.tar.gz")" != "$sha" ]]; then
    rm -rf "$tmp"
    die "The downloaded uv tool failed its checksum check, so it was not used."
  fi
  mkdir -p "${TOOLS}/bin"
  tar -xzf "${tmp}/uv.tar.gz" -C "${TOOLS}/bin" --strip-components=1
  rm -rf "$tmp"
  UV_BIN="${TOOLS}/bin/uv"
  ok "Installed uv ${UV_VERSION}"
}

install_python_env() {
  use_system_certificates
  ensure_uv
  info "Creating the Python ${PY_VERSION} environment in ${VENV} (downloads Python if this computer does not have it)"
  UV_PYTHON_INSTALL_DIR="${TOOLS}/python" "$UV_BIN" venv --python "$PY_VERSION" --python-preference system "$VENV"
}

# Prints "<file> <sha256>" for the newest Node 22 Linux tarball listed in a SHASUMS256.txt.
pick_node_tarball() {
  local sums="$1" arch="$2" line
  line="$({ grep -E "^[0-9a-f]{64}  node-v[0-9]+\.[0-9]+\.[0-9]+-linux-${arch}\.tar\.gz\$" <<< "$sums" || true; } | head -n 1)"
  [[ -n $line ]] || return 1
  printf '%s %s' "${line#*  }" "${line%% *}"
}

install_node() {
  local arch tmp sums picked file sha version base="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
  arch="$(node_arch)" || die "This CPU ($(uname -m)) is not supported by the automatic Node.js install. Install Node ${NODE_MAJOR} (${MIN_NODE} or newer) yourself."
  tmp="$(mktemp -d)"
  download "${base}/SHASUMS256.txt" "${tmp}/SHASUMS256.txt"
  sums="$(cat "${tmp}/SHASUMS256.txt")"
  picked="$(pick_node_tarball "$sums" "$arch")" || die "Could not find a Node.js ${NODE_MAJOR} download for this computer."
  file="${picked%% *}"
  sha="${picked##* }"
  version="$(parse_version "$file")"
  version_ge "$version" "$MIN_NODE" || die "The newest Node.js ${NODE_MAJOR} release found (${version}) is older than the required ${MIN_NODE}."
  download "${base}/${file}" "${tmp}/${file}"
  if [[ "$(sha256_of "${tmp}/${file}")" != "$sha" ]]; then
    rm -rf "$tmp"
    die "The downloaded Node.js failed its checksum check, so it was not used."
  fi
  rm -rf "${TOOLS}/node"
  mkdir -p "${TOOLS}/node"
  tar -xzf "${tmp}/${file}" -C "${TOOLS}/node" --strip-components=1
  rm -rf "$tmp"
  ok "Installed Node.js ${version}"
}

install_docker() {
  detect_distro
  if [[ $DISTRO_FAMILY == "other" ]]; then
    die "This Linux (${DISTRO_ID:-unknown}) is not covered by the automatic Docker install. Install Docker Engine and the compose plugin from https://docs.docker.com/engine/install/ and run this again."
  fi
  local script
  script="$(mktemp)"
  download "https://get.docker.com" "$script"
  info "Running Docker's official install script (it will ask for your sudo password)"
  as_root sh "$script"
  rm -f "$script"
  if have systemctl; then
    as_root systemctl enable --now docker || note "Could not start the Docker service automatically."
  fi
  if [[ $EUID -ne 0 ]]; then
    as_root usermod -aG docker "$USER"
    note "You were added to the 'docker' group. If Docker later says permission denied, log out and back in once."
  fi
}

install_components() {
  local item
  for item in "$@"; do
    case "$item" in
      python)
        step "Installing Python"
        install_python_env
        ;;
      node)
        step "Installing Node.js"
        install_node
        ;;
      docker)
        step "Installing Docker Engine"
        install_docker
        ;;
    esac
  done
  use_local_tools
}

# ------------------------------------------------------------------------------------------------
# Docker
# ------------------------------------------------------------------------------------------------
# True when the account is in the 'docker' group (the group may not apply to this shell yet).
in_docker_group() {
  id -nG "$USER" 2> /dev/null | tr ' ' '\n' | grep -qx docker || getent group docker | grep -qw "$USER"
}

# After docker group membership is added the current shell does not have it yet; run the rest under it.
# An account that is not in the group yet is added (the group is created if it is missing), after asking,
# so no log out is needed. On failure DOCKER_PERMISSION_WHY says which condition stopped it.
DOCKER_PERMISSION_WHY=""
reexec_with_docker_group() {
  if [[ -n ${ELEVADR_IN_DOCKER_GROUP:-} ]]; then
    DOCKER_PERMISSION_WHY="it was already retried with the 'docker' group applied and Docker still refused"
    return 1
  fi
  if ! have sg; then
    DOCKER_PERMISSION_WHY="the 'sg' command is not available to apply the group"
    return 1
  fi
  if ! in_docker_group; then
    if [[ $EUID -eq 0 ]]; then
      DOCKER_PERMISSION_WHY="this is running as root, which should not need the group"
      return 1
    fi
    local make_group=0
    getent group docker > /dev/null 2>&1 || make_group=1
    confirm_step "Allow your account to use Docker" \
      "Docker is running, but only members of the 'docker' group may use it, and '${USER}' is not one yet" \
      "$([[ $make_group -eq 1 ]] && echo "Create the 'docker' group, then add" || echo "Add") '${USER}' to it (may ask for your sudo password)" \
      "This lets this account control Docker, which is the same as having administrator rights on this computer"
    if [[ $make_group -eq 1 ]]; then
      as_root groupadd docker || {
        DOCKER_PERMISSION_WHY="the 'docker' group could not be created"
        return 1
      }
    fi
    as_root usermod -aG docker "$USER" || {
      DOCKER_PERMISSION_WHY="adding ${USER} to the 'docker' group failed"
      return 1
    }
    ok "Added ${USER} to the 'docker' group"
  fi
  note "Continuing with Docker permissions applied."
  local cmd
  cmd="$(printf '%q ' env ELEVADR_IN_DOCKER_GROUP=1 bash "${BASH_SOURCE[0]}" "${ORIGINAL_ARGS[@]}")"
  exec sg docker -c "$cmd"
}

# Stops with advice, including what the system reports, when Docker refuses this account.
die_docker_permission() {
  local sock="/var/run/docker.sock" detail=""
  if [[ -e $sock ]]; then
    detail="  The Docker socket is $(stat -c '%U:%G mode %a' "$sock" 2> /dev/null || echo unknown); this account's groups: $(id -nG 2> /dev/null || echo unknown)."
  else
    detail="  The Docker socket ${sock} was not found; Docker may be installed another way (snap, rootless, or a remote host)."
  fi
  die "Docker is running, but your account is not allowed to use it yet${DOCKER_PERMISSION_WHY:+ (${DOCKER_PERMISSION_WHY})}. Log out of Linux and back in (so the 'docker' group applies), then run this again.
${detail}"
}

DOCKER_SOCKET="/var/run/docker.sock"

# Docker started before the 'docker' group existed leaves its socket owned by root, so group membership does not
# help. Restarting the service re-creates the socket with the 'docker' group; failing that, hand it over directly.
# Returns 1 when the socket's group is not the problem.
fix_docker_socket_group() {
  [[ -S $DOCKER_SOCKET ]] || return 1
  local owner_group
  owner_group="$(stat -c %G "$DOCKER_SOCKET" 2> /dev/null || true)"
  [[ -n $owner_group && $owner_group != docker ]] || return 1
  confirm_step "Fix who may use Docker" \
    "Docker's socket belongs to the group '${owner_group}', not 'docker', so being in the 'docker' group does not help (this happens when Docker started before that group existed)" \
    "Restart the Docker service so its socket is given to the 'docker' group (may ask for your sudo password)" \
    "Containers that are running are interrupted briefly while the service restarts"
  getent group docker > /dev/null 2>&1 || as_root groupadd docker || return 1
  if have systemctl; then
    as_root systemctl restart docker.socket 2> /dev/null || true
    as_root systemctl restart docker || true
  fi
  local i
  for ((i = 0; i < 10; i++)); do
    [[ "$(stat -c %G "$DOCKER_SOCKET" 2> /dev/null || true)" == docker ]] && return 0
    sleep 1
  done
  note "The restart did not change the socket's group; setting it directly (this lasts until Docker restarts)."
  as_root chgrp docker "$DOCKER_SOCKET" || return 1
  as_root chmod 660 "$DOCKER_SOCKET" || return 1
  return 0
}

# Docker is running but refused this account: repair the socket's group if that is the cause, then apply the group.
handle_docker_denied() {
  fix_docker_socket_group || true
  check_docker
  if [[ $DOCKER_RUNNING -eq 0 && $DOCKER_DENIED -eq 1 ]]; then
    reexec_with_docker_group || die_docker_permission
  fi
}

ensure_docker_running() {
  check_docker
  if [[ $DOCKER_RUNNING -eq 1 ]]; then
    ok "Docker engine is running"
    return 0
  fi
  if [[ $DOCKER_DENIED -eq 1 ]]; then
    handle_docker_denied
    if [[ $DOCKER_RUNNING -eq 1 ]]; then
      ok "Docker engine is running"
      return 0
    fi
  fi
  info "Starting the Docker service (it may ask for your sudo password)"
  if have systemctl; then
    as_root systemctl start docker || true
  fi
  local i
  for ((i = 0; i < DOCKER_WAIT_SECONDS / 3; i++)); do
    if docker info > /dev/null 2>&1; then
      ok "Docker engine is running"
      return 0
    fi
    sleep 3
  done
  check_docker
  if [[ $DOCKER_DENIED -eq 1 ]]; then
    handle_docker_denied
    if [[ $DOCKER_RUNNING -eq 1 ]]; then
      ok "Docker engine is running"
      return 0
    fi
  fi
  die "Docker did not become ready. Try 'sudo systemctl status docker' to see why, then run this again."
}

compose() {
  local files=(-f "$COMPOSE_FILE")
  [[ -f $COMPAT_FLAG && -f $COMPAT_COMPOSE_FILE ]] && files+=(-f "$COMPAT_COMPOSE_FILE")
  docker compose --env-file "$ENV_FILE" "${files[@]}" "$@"
}

# A secrets file copied from another computer will not match this computer's database.
remove_stale_secrets() {
  [[ -f $ENV_FILE ]] || return 0
  if docker volume inspect "$DOCKER_VOLUME" > /dev/null 2>&1; then
    info "Existing eleVADR database found; keeping its settings."
    return 0
  fi
  confirm_step "Remove the old secrets file" \
    "Delete ${ENV_FILE}" \
    "It holds passwords and keys from another computer and does not match this one" \
    "A fresh one is created in the setup step; no saved analysis data is touched"
  rm -f "$ENV_FILE"
  note "Removed a secrets file left over from another computer; a fresh one will be created."
}

check_database() {
  [[ -f $ENV_FILE ]] || die ".elevadr-platform.env does not exist. Run: bash elevadr.sh first-run"
  compose ps --status running mongodb > /dev/null 2>&1 || die "The eleVADR MongoDB container is not running."
  local health
  health="$(docker inspect --format '{{.State.Health.Status}}' elevadr-mongodb 2> /dev/null || true)"
  [[ $health == "healthy" ]] || die "eleVADR MongoDB health is '${health:-unknown}'."
  ok "eleVADR MongoDB is running and healthy on localhost only."
}

# True when MongoDB's own log shows the container could not start its program ("exec ...: operation not permitted"),
# which Docker's 'no-new-privileges' setting causes on some computers.
mongodb_blocked_by_no_new_privileges() {
  [[ -f $COMPAT_FLAG ]] && return 1
  [[ -f $COMPAT_COMPOSE_FILE ]] || return 1
  docker logs --tail 25 elevadr-mongodb 2>&1 | grep -qi "exec .*operation not permitted"
}

offer_mongodb_compat() {
  confirm_step "Start MongoDB without Docker's 'no-new-privileges' setting" \
    "MongoDB's container cannot start on this computer: Docker reports 'operation not permitted' when it runs the container's first program" \
    "Start it again without that one hardening setting (MongoDB still listens on this computer only and still needs its password)" \
    "The choice is remembered in .elevadr-no-new-privileges-off; delete that file to go back to the default"
  : > "$COMPAT_FLAG"
  note "MongoDB will start without 'no-new-privileges' on this computer."
}

CPUINFO_FILE="/proc/cpuinfo"

# MongoDB 5 and later need a CPU with AVX. Virtual machines often hide it, and the container then restarts forever.
cpu_has_avx() {
  grep -qw avx "$CPUINFO_FILE" 2> /dev/null
}

# Shows what MongoDB itself reported, and the usual cause on a virtual machine.
explain_mongodb_failure() {
  printf '\n  What MongoDB reported (last lines of its log):\n'
  docker logs --tail 25 elevadr-mongodb 2>&1 | sed 's/^/    /' || true
  if [[ -r $CPUINFO_FILE ]] && ! cpu_has_avx; then
    note "This computer's CPU does not report AVX, which MongoDB 8 needs. In a virtual machine, set the CPU type to 'host' (or turn on AVX / pass-through of host CPU features) in VirtualBox, VMware, Hyper-V or virt-manager, restart the VM, and run this again."
  fi
}

setup_database() {
  have docker || die "Docker is not installed or is not on PATH."
  docker info > /dev/null 2>&1 || die "The Docker engine is not running."
  "$PY" -m backend.auth.local_runtime init
  info "Starting MongoDB Community Server..."
  if ! compose up -d --wait --wait-timeout 90; then
    compose ps || true
    if mongodb_blocked_by_no_new_privileges && offer_mongodb_compat; then
      compose up -d --force-recreate --wait --wait-timeout 90 || {
        compose ps || true
        explain_mongodb_failure
        die "MongoDB did not become healthy, even without the 'no-new-privileges' setting."
      }
    else
      explain_mongodb_failure
      die "MongoDB did not become healthy."
    fi
  fi
  check_database
  info "Configuring the least-privilege application database user..."
  local rc=0
  "$PY" -m backend.auth.local_runtime provision-app-user || rc=$?
  if [[ $rc -eq 3 ]]; then
    note "Install the platform Python dependencies, then run provision-app-user again."
  elif [[ $rc -ne 0 ]]; then
    die "Could not set up the database user (exit code ${rc})."
  fi
}

# ------------------------------------------------------------------------------------------------
# Commands
# ------------------------------------------------------------------------------------------------
require_python_env() {
  [[ -x $PY ]] || die "eleVADR is not set up on this computer yet. Run: bash elevadr.sh setup"
}

cmd_check() {
  require_python_env
  "$PY" -m backend.integration.deployment_preflight "$@"
}

CERTIFICATE_HELP="If the messages above mention a certificate (for example UnknownIssuer), your network probably re-signs secure traffic with its own certificate. Ask your IT team for it (a .crt file), then run: sudo cp <file>.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates, and run this again."

# Trust the computer's certificate store as well as the built-in lists, so a company network that re-signs secure
# traffic works once its certificate is installed on the computer (the same store curl and Docker already use).
use_system_certificates() {
  export UV_SYSTEM_CERTS="${UV_SYSTEM_CERTS:-1}" UV_NATIVE_TLS="${UV_NATIVE_TLS:-1}"
  case " ${NODE_OPTIONS:-} " in
    *" --use-system-ca "*) ;;
    *) export NODE_OPTIONS="${NODE_OPTIONS:+${NODE_OPTIONS} }--use-system-ca" ;;
  esac
}

cmd_first_run() {
  cd "$ROOT"
  require_python_env
  use_local_tools
  printf 'eleVADR first-run setup\n'
  "$PY" -m backend.integration.deployment_preflight || die "The deployment check failed. Read the FAIL lines above."
  use_system_certificates
  step "[1/4] Installing platform Python dependencies"
  ensure_uv
  "$UV_BIN" pip install --python "$PY" --require-hashes -r backend/requirements-platform.lock.txt || die "Installing the Python packages failed. $CERTIFICATE_HELP"
  step "[2/4] Installing frontend dependencies from the lock file"
  (cd frontend && npm ci) || die "Installing the web interface packages failed. $CERTIFICATE_HELP"
  step "[3/4] Preparing local MongoDB"
  setup_database
  step "[4/4] Checking the administrator account"
  local rc=0 name
  "$PY" -m backend.auth.env_runner backend.auth.has_users || rc=$?
  if [[ $rc -eq 1 ]]; then
    is_interactive || die "Creating the administrator needs a terminal (you type the password). Run: bash elevadr.sh first-run"
    printf 'No eleVADR users exist yet. Create the first administrator.\n'
    read -r -p "Administrator username [admin]: " name
    name="${name:-admin}"
    "$PY" -m backend.auth.env_runner backend.auth.create_user "$name" --role admin
  elif [[ $rc -ne 0 ]]; then
    die "Could not check for existing users (exit code ${rc})."
  fi
  "$PY" -m backend.auth.enable_auth
  "$PY" -m backend.integration.deployment_preflight --initialized
  printf '\nPASS: eleVADR first-run setup completed.\nStart the application with: bash elevadr.sh start\n'
}

cmd_prepare_zeek() {
  have docker || die "Docker was not found. Install Docker Engine or set ELEVADR_ZEEK_COMMAND."
  docker info > /dev/null 2>&1 || die "Docker is installed but not running."
  printf 'Pulling %s ...\n' "$ZEEK_IMAGE"
  docker pull "$ZEEK_IMAGE"
}

cmd_create_user() {
  cd "$ROOT"
  require_python_env
  [[ $# -gt 0 ]] || die "Usage: bash elevadr.sh create-user NAME [--role admin|analyst|read_only] [--email ADDRESS]"
  check_database
  "$PY" -m backend.auth.env_runner backend.auth.create_user "$@"
}

cmd_db_start() {
  [[ -f $ENV_FILE ]] || die "Run: bash elevadr.sh first-run"
  compose up -d --wait --wait-timeout 90
  check_database
}

cmd_db_stop() {
  [[ -f $ENV_FILE ]] || return 0
  compose stop mongodb
}

is_ours() {
  # True if the process still looks like the eleVADR process the pid file was written for (guards against pid reuse).
  local name="$1" pid="$2" cmdline
  [[ -r /proc/${pid}/cmdline ]] || return 1
  cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline")"
  case "$name" in
    backend) [[ $cmdline == *backend* ]] ;;
    frontend) [[ $cmdline == *npm* || $cmdline == *vite* || $cmdline == *node* ]] ;;
    *) return 1 ;;
  esac
}

stop_services() {
  local name pid_file pid i
  for name in frontend backend; do
    pid_file="${RUN_DIR}/${name}.pid"
    [[ -f $pid_file ]] || continue
    pid="$(cat "$pid_file")"
    if [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2> /dev/null && is_ours "$name" "$pid"; then
      info "Stopping eleVADR ${name} (process ${pid})"
      kill -TERM -- "-${pid}" 2> /dev/null || kill -TERM "$pid" 2> /dev/null || true
      for ((i = 0; i < 20; i++)); do
        kill -0 "$pid" 2> /dev/null || break
        sleep 0.5
      done
      if kill -0 "$pid" 2> /dev/null; then
        kill -KILL -- "-${pid}" 2> /dev/null || kill -KILL "$pid" 2> /dev/null || true
      fi
    fi
    rm -f "$pid_file"
  done
}

launch() {
  local name="$1" dir="$2"
  shift 2
  mkdir -p "$RUN_DIR"
  (
    cd "$dir"
    setsid nohup "$@" > "${RUN_DIR}/${name}.log" 2>&1 < /dev/null &
    echo $! > "${RUN_DIR}/${name}.pid"
  )
}

cleanup_zeek_containers() {
  have docker || return 0
  docker info > /dev/null 2>&1 || return 0
  local id
  while IFS= read -r id; do
    [[ -n $id ]] || continue
    info "Removing eleVADR Zeek container ${id}"
    docker rm -f "$id" > /dev/null
  done < <(docker ps -aq --filter "label=elevadr.managed=true" --filter "label=elevadr.component=zeek")
}

cmd_start() {
  cd "$ROOT"
  require_python_env
  use_local_tools
  printf '==================================================\n         eleVADR restart\n==================================================\n'
  printf 'WARNING: In-memory processing jobs will be lost.\nMongoDB, stored reports, PCAPs, and contexts are preserved.\n\n'
  printf '[1/5] Stopping existing frontend and backend...\n'
  stop_services
  printf '[2/5] Checking that the ports are free...\n'
  local port
  for port in "$BACKEND_PORT" "$FRONTEND_PORT"; do
    if port_open "$port"; then
      die "Port ${port} is already used by another program. Close it, then try again."
    fi
  done
  printf '[3/5] Cleaning up leftover eleVADR Zeek containers...\n'
  cleanup_zeek_containers
  printf '[4/5] Checking configuration...\n'
  if [[ -f $ENV_FILE ]]; then
    echo "Platform environment file found."
  else
    echo "WARNING: Platform environment file missing; authentication may be disabled."
  fi
  if [[ -n ${ELEVADR_ZEEK_COMMAND:-} ]]; then
    echo "Zeek: explicit command configured."
  elif have zeek; then
    echo "Zeek: native runtime available."
  else
    echo "Zeek: Docker fallback ${ZEEK_IMAGE}"
  fi
  printf '[5/5] Starting backend and frontend...\n'
  launch backend "$ROOT" env PYTHONUNBUFFERED=1 "$PY" -m backend.auth.env_runner backend.integration.http_reference_server --host 127.0.0.1 --port "$BACKEND_PORT"
  launch frontend "${ROOT}/frontend" npm start -- --host 127.0.0.1 --port "$FRONTEND_PORT" --strictPort
  printf '\nServices launched. Logs: %s\n' "$RUN_DIR"
  printf 'Frontend: http://127.0.0.1:%s/\nBackend:  http://127.0.0.1:%s/\n' "$FRONTEND_PORT" "$BACKEND_PORT"
}

cmd_stop() {
  stop_services
  printf 'eleVADR frontend and backend have been stopped.\n'
}

cmd_status() {
  local name port
  for name in backend frontend; do
    if [[ $name == backend ]]; then port="$BACKEND_PORT"; else port="$FRONTEND_PORT"; fi
    if port_open "$port"; then
      ok "${name} is answering on 127.0.0.1:${port}"
    else
      note "${name} is not running"
    fi
  done
  if have docker && docker inspect --format '{{.State.Health.Status}}' elevadr-mongodb > /dev/null 2>&1; then
    ok "MongoDB container: $(docker inspect --format '{{.State.Health.Status}}' elevadr-mongodb)"
  else
    note "MongoDB container is not running"
  fi
}

open_browser() {
  if [[ $NO_BROWSER -eq 1 ]]; then
    return 0
  fi
  if have xdg-open && [[ -n ${DISPLAY:-}${WAYLAND_DISPLAY:-} ]]; then
    xdg-open "http://127.0.0.1:${FRONTEND_PORT}/" > /dev/null 2>&1 &
  fi
}

wait_for_app() {
  info "Waiting for eleVADR to come up..."
  if wait_port "$BACKEND_PORT" 120 && wait_port "$FRONTEND_PORT" 120; then
    ok "eleVADR is running"
    return 0
  fi
  die "eleVADR started but is not answering yet. Look at the logs in ${RUN_DIR} (backend.log and frontend.log)."
}

warn_if_synced_folder() {
  case "$ROOT" in
    */Dropbox/* | */OneDrive/* | */"Google Drive"/* | */iCloud*)
      note "This folder looks cloud-synced (${ROOT}). Syncing can break the install and would upload secrets and captures; consider moving it."
      ;;
  esac
}

cmd_setup() {
  cd "$ROOT"
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "This script is for Linux. On Windows use Setup_eleVADR.bat."
  fi
  if [[ $EUID -eq 0 ]]; then
    note "You are running as root. eleVADR's files would be owned by root; a normal user account is recommended."
  fi
  printf '\n  eleVADR automatic setup (Linux)\n  -------------------------------\n'

  step "Step 1 of 6: Checking this computer"
  confirm_step "Check this computer" \
    "Look for Python ${PY_VERSION} (in .venv), Node.js ${NODE_MAJOR} and Docker with the compose plugin" \
    "Nothing is installed or changed in this step"
  use_local_tools
  warn_if_synced_folder
  check_components
  if [[ $CHECK_ONLY -eq 1 ]]; then
    if [[ ${#MISSING[@]} -eq 0 ]]; then
      info "Everything needed is installed."
    else
      info "Missing: ${MISSING[*]}"
    fi
    return 0
  fi

  step "Step 2 of 6: Installing what is missing"
  local just_installed_docker=0 what=()
  if [[ ${#MISSING[@]} -eq 0 ]]; then
    ok "Nothing to install"
  else
    [[ " ${MISSING[*]} " == *" docker "* ]] && just_installed_docker=1
    [[ " ${MISSING[*]} " == *" python "* ]] && what+=("Create the Python ${PY_VERSION} environment in .venv using the 'uv' tool (a checksum-verified download from GitHub, kept inside this folder). Uses this computer's Python ${PY_VERSION} if it has one, otherwise downloads one. No admin rights.")
    [[ " ${MISSING[*]} " == *" node "* ]] && what+=("Install Node.js ${NODE_MAJOR} into .tools/node from nodejs.org (checked against its published checksum). No admin rights.")
    [[ $just_installed_docker -eq 1 ]] && what+=("Install Docker Engine with Docker's official install script (get.docker.com). This needs administrator rights (sudo), adds Docker's package source, and adds your user to the 'docker' group.")
    confirm_step "Install what is missing" "${what[@]}"
    install_components "${MISSING[@]}"
    check_components
    if [[ ${#MISSING[@]} -gt 0 ]]; then
      die "Still missing after installing: ${MISSING[*]}. Read the messages above."
    fi
  fi

  step "Step 3 of 6: Starting Docker"
  confirm_step "Make sure Docker is running" \
    "Start the Docker service if it is not already running (may ask for your sudo password)" \
    "Wait up to ${DOCKER_WAIT_SECONDS} seconds for it to be ready"
  ensure_docker_running
  remove_stale_secrets

  step "Step 4 of 6: Setting up eleVADR (this takes several minutes)"
  confirm_step "Set up eleVADR (first-run)" \
    "Install eleVADR's Python packages, checked against fixed checksums" \
    "Install the web interface packages (npm)" \
    "Create this computer's secret keys and start the local database (MongoDB in Docker)" \
    "Ask you to choose the administrator username and password" \
    "Turn on sign-in and re-check everything"
  printf '\n  You will be asked to choose an administrator username and password.\n  Press Enter to accept the username "admin". The password needs at least 12 characters.\n  Letters do not show as you type. Write the password down.\n\n'
  cmd_first_run

  step "Step 5 of 6: Downloading the packet analyzer (Zeek)"
  confirm_step "Download the Zeek packet analyzer" \
    "Download the Zeek container image (${ZEEK_IMAGE}) with Docker (can be large)" \
    "If it fails, it is downloaded the first time you analyze a capture instead"
  if cmd_prepare_zeek; then
    ok "Zeek is ready"
  else
    note "Could not pre-download Zeek. It will download the first time you analyze a capture."
  fi

  if [[ $NO_START -eq 1 ]]; then
    step "Done (not started, as requested)"
    return 0
  fi

  step "Step 6 of 6: Starting eleVADR"
  confirm_step "Start eleVADR" \
    "Start the backend and the web interface in the background (logs go to .elevadr-run/)" \
    "Wait until the app answers" \
    "Open http://127.0.0.1:${FRONTEND_PORT}/ in your browser if a desktop is available"
  cmd_start
  wait_for_app
  open_browser
  printf '\n  %sALL DONE%s\n' "$C_GREEN" "$C_OFF"
  printf '  Open:  http://127.0.0.1:%s/\n' "$FRONTEND_PORT"
  printf '  Sign in with the administrator username and password you just chose.\n'
  printf '  Stop it later with:  bash elevadr.sh stop     Start it again with:  bash elevadr.sh start\n'
}

usage() {
  sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

main() {
  local cmd="setup"
  if [[ $# -gt 0 && $1 != -* ]]; then
    cmd="$1"
    shift
  fi
  case "$cmd" in
    setup)
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --yes | -y) YES=1 ;;
          --check-only) CHECK_ONLY=1 ;;
          --no-start) NO_START=1 ;;
          --no-browser) NO_BROWSER=1 ;;
          *) die "Unknown option: $1 (see: bash elevadr.sh help)" ;;
        esac
        shift
      done
      use_local_tools
      cmd_setup
      ;;
    first-run) cmd_first_run ;;
    start) cmd_start ;;
    stop) cmd_stop ;;
    status) cmd_status ;;
    check) cmd_check "$@" ;;
    create-user) cmd_create_user "$@" ;;
    prepare-zeek) cmd_prepare_zeek ;;
    db-start) cmd_db_start ;;
    db-stop) cmd_db_stop ;;
    help | --help | -h) usage ;;
    *) die "Unknown command: ${cmd} (see: bash elevadr.sh help)" ;;
  esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
