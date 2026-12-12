#!/usr/bin/env bash
# ASPM installer. Asks what you want, writes .env + config, pulls images, starts everything,
# configures DefectDojo / Dependency-Track and tells you what is left to do by hand.
#
#   ./setup.sh                 interactive (default answer = the full package)
#   ./setup.sh --yes           no questions: full package with generated passwords
#   ./setup.sh --help          all options
#
# Needs only: bash, docker (with the compose plugin >= 2.24). No Python on the host.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ASPM_HOME="$(pwd -P)"
TS="$(date +%Y%m%d-%H%M%S)"

# ------------------------------------------------------------------ output helpers
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'; else B=; G=; Y=; R=; N=; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '%s  ok%s  %s\n' "$G" "$N" "$*"; }
warn() { printf '%s warn%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%s fail%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
trap 'die "unexpected error at setup.sh line $LINENO (see the message above)"' ERR
MANUAL=()                       # things the person must do by hand, collected for the summary
manual() { MANUAL+=("$*"); }

usage() {
cat <<'EOF'
Usage: ./setup.sh [options]

  -y, --yes               do not ask anything; use defaults / values already in .env or the environment
      --profile P         full (default) | minimal (DefectDojo + orchestrator, no scanners) | custom
      --tools LIST        scanners to install (implies --profile custom): names, groups or numbers from the catalogue,
                          e.g. trivy,nuclei,gitleaks   or   tested,ready,-zap   (see ./aspmctl catalog)
      --no-dependency-track   do not install Dependency-Track
      --external-dojo URL     use an existing DefectDojo (token via DOJO_TOKEN env or prompt)
      --no-start          write the configuration only; do not pull images or start containers
      --skip-pull         do not pull images (already present / offline)
      --skip-gvm-init     do not download/initialise Greenbone now
      --gvm-init          only (re)run the Greenbone initialisation, then exit
      --accept-scan-policy    confirm you are authorised to scan the targets you will add (needed with --yes)
      --reconfigure       re-run the questions on an existing install (defaults = current values)
  -h, --help              this text

Any answer can also be given as an environment variable, e.g.
  ASPM_TOOLS=trivy,nuclei TZ=Europe/Paris SMTP_HOST=smtp.example.com ./setup.sh --yes --accept-scan-policy
Names: see .env.example.   All commands: docs/COMMANDS.md
EOF
}

# ------------------------------------------------------------------ arguments
YES=false; PROFILE=""; NO_START=false; SKIP_PULL=false; SKIP_GVM=false; GVM_ONLY=false; ACCEPT=false
NO_DT=false; EXT_DOJO_URL=""
while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) YES=true ;;
    --profile) PROFILE="${2:?}"; shift ;;
    --tools) ASPM_TOOLS="${2-}"; PROFILE=custom; shift ;;
    --no-dependency-track) NO_DT=true ;;
    --external-dojo) EXT_DOJO_URL="${2:?}"; shift ;;
    --no-start) NO_START=true ;;
    --skip-pull) SKIP_PULL=true ;;
    --skip-gvm-init) SKIP_GVM=true ;;
    --gvm-init) GVM_ONLY=true ;;
    --accept-scan-policy) ACCEPT=true ;;
    --reconfigure) ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown option: $1" ;;
  esac
  shift
done
if ! $YES && ! $GVM_ONLY && [ ! -t 0 ]; then die "no terminal for questions: use --yes (see --help)"; fi

# ------------------------------------------------------------------ generic helpers
rand_alnum() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
# Satisfies typical password policies: upper, lower, digit, symbol.
gen_pw() { printf '%sAa1-%s' "$(rand_alnum 10)" "$(rand_alnum 10)"; }

ask() {            # ask VAR "question" [default]
  local var=$1 q=$2 def=${3-} cur=${!1-} ans
  [ -n "$cur" ] && def=$cur
  if $YES; then printf -v "$var" '%s' "$def"; return 0; fi
  read -r -p "$q [$def]: " ans || ans=""
  printf -v "$var" '%s' "${ans:-$def}"
}
ask_yn() {         # ask_yn VAR "question" y|n   -> VAR=y or n
  local var=$1 q=$2 def=${3:-y} cur=${!1-} ans
  [ -n "$cur" ] && def=$cur
  if $YES; then printf -v "$var" '%s' "$def"; return 0; fi
  while true; do
    read -r -p "$q [$([ "$def" = y ] && echo Y/n || echo y/N)]: " ans || ans=""
    ans=${ans:-$def}; ans=$(printf '%s' "$ans" | tr 'A-Z' 'a-z')
    case "$ans" in y|yes) printf -v "$var" y; return 0 ;; n|no) printf -v "$var" n; return 0 ;; esac
  done
}
ask_secret() {     # ask_secret VAR "question" ; empty answer keeps the current value
  local var=$1 q=$2 cur=${!1-} ans
  if $YES; then return 0; fi
  local hint="leave empty to skip"; [ -n "$cur" ] && hint="Enter = keep current"
  read -rs -p "$q [$hint]: " ans || ans=""; echo
  [ -n "$ans" ] && printf -v "$var" '%s' "$ans"
  return 0
}
need_safe() {      # values go into a single-quoted .env line
  case "$2" in *\'*|*$'\n'*) die "$1 must not contain a single quote or a line break" ;; esac
}
valid_email_list() { # "a@x.org, b@y.org" -> ok / fail
  local e; IFS=',' read -ra arr <<<"$1"
  for e in "${arr[@]}"; do e=$(echo "$e" | xargs); [[ "$e" =~ ^[^@[:space:],]+@[^@[:space:],]+$ ]] || return 1; done
}
yaml_list() {      # "a, b" -> ["a", "b"]
  local out="" e; IFS=',' read -ra arr <<<"$1"
  for e in "${arr[@]}"; do e=$(echo "$e" | xargs); [ -n "$e" ] && out+="${out:+, }\"$e\""; done
  printf '[%s]' "$out"
}
urlenc() {         # percent-encode (for DD_EMAIL_URL)
  local s=$1 i c out=""
  for ((i=0; i<${#s}; i++)); do c=${s:i:1}
    case "$c" in [a-zA-Z0-9.~_-]) out+="$c" ;; *) out+=$(printf '%%%02X' "'$c") ;; esac
  done; printf '%s' "$out"
}
retry() {          # retry N description cmd...   (network hiccups and Docker first-use races are transient)
  local n=$1 what=$2 i=1; shift 2
  until "$@"; do
    [ "$i" -ge "$n" ] && return 1
    warn "$what failed (attempt $i/$n): retrying in $((i*10))s"; sleep $((i*10)); i=$((i+1))
  done
}
in_list() { case ",$2," in *",$1,"*) return 0 ;; esac; return 1; }
load_env_file() {  # load KEY='value' lines; never overrides variables already set in the environment
  local k v
  while IFS='=' read -r k v; do
    case "$k" in ''|\#*) continue ;; esac
    v=${v#\'}; v=${v%\'}
    [ -z "${!k+x}" ] && printf -v "$k" '%s' "$v" || true
  done <"$1"
}

# ------------------------------------------------------------------ load previous answers + versions
[ -f .env ] && { load_env_file .env; EXISTING=true; } || EXISTING=false
# pinned versions always come from versions.env (so a git pull + setup upgrades them)
while IFS='=' read -r k v; do case "$k" in ''|\#*) ;; *) printf -v "$k" '%s' "$v" ;; esac; done <versions.env

export PYTHON_IMAGE
PYCAT="$ASPM_HOME/scripts/pycat.sh"
declare -A MISSING_SEC=()       # tool -> names of credentials still missing
declare -A TOOLSEC=()                # secrets of catalogue tools (name -> value), stored in secrets/tools.env
if [ -f secrets/tools.env ]; then
  while IFS='=' read -r k v; do case "$k" in ''|\#*) continue ;; esac; v=${v#\'}; v=${v%\'}; TOOLSEC[$k]=$v; done <secrets/tools.env
fi
UNPINNED_LIST=(); TOOL_NOTES=(); NEED_SECRETS=(); OPTS_NEEDED=()
CATALOG=$(cd tools-available && ls *.yml 2>/dev/null | sed 's/\.yml$//' | tr '\n' ',' | sed 's/,$//')
[ -n "$CATALOG" ] || die "tools-available/ is empty: is this a complete checkout?"
tool_desc() {
  case "$1" in
    trivy)  echo "container image + repository vulnerability/secret scan, SBOMs (needs Docker only)";;
    nuclei) echo "web CVE detection (passive on prod, standard on preprod)";;
    zap)    echo "OWASP ZAP full DAST scan of preprod (needs ~4 GB RAM while running)";;
    wpscan) echo "WordPress scanner (free API token needed for vulnerability data)";;
    gvm)    echo "Greenbone/OpenVAS network scan of servers (large download, 4-6 GB RAM while running)";;
    wazuh)  echo "pull vulnerability findings from YOUR existing Wazuh indexer (Wazuh 4.8+)";;
    *)      echo "custom tool";;
  esac
}

# ------------------------------------------------------------------ catalogue picker
CAT_OK=true; "$PYCAT" menu >/dev/null 2>&1 || CAT_OK=false
pick_tools() {      # interactive: shows the catalogue, lets the person choose, sets ASPM_TOOLS
  local def=tested sel names n _okc
  [ -n "${ASPM_TOOLS-}" ] && def=$ASPM_TOOLS
  "$PYCAT" menu
  say ""
  say "  How to choose (separate with commas or spaces):"
  say "    numbers:  3 7 10-14        names:  gitleaks hadolint"
  say "    groups:   tested ready setup | source web images servers | all none"
  say "    remove:   put - in front,  e.g.  all,-zap"
  say "    ?name = details of one tool (what it scans, notes, what it needs)"
  while true; do
    read -r -p "Your choice [${def:0:60}$([ ${#def} -gt 60 ] && echo ...)]: " sel || sel=""
    sel=$(printf '%s' "$sel" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    case "$sel" in
      \?*)       "$PYCAT" info "$(printf '%s' "${sel#\?}" | sed 's/^[[:space:]]*//')" || true; continue ;;
      info\ *)   "$PYCAT" info "${sel#info }" || true; continue ;;
      i|I)       "$PYCAT" infolist; continue ;;
    esac
    names=$("$PYCAT" select "${sel:-$def}") || continue
    n=$(printf '%s' "$names" | grep -c . || true)
    if [ "$n" -eq 0 ]; then say "  No scanner selected (you can add some later: ./aspmctl catalog)."
    else say "  You selected $n tool(s):"; "$PYCAT" summary $names | sed 's/^/    /'; fi
    _okc=""; ask_yn _okc "Continue with this selection?" y
    [ "$_okc" = y ] && break
  done
  ASPM_TOOLS=$(printf '%s' "$names" | paste -sd, -)
}

# ------------------------------------------------------------------ gvm-only mode needs functions below; define them first
GVM_URL='https://greenbone.github.io/docs/latest/_static/docker-compose-22.4.yml'
dc() { docker compose "$@"; }
# run a command as root inside the orchestrator image (no entrypoint): used for files that Docker/containers own
crun() { docker compose run --rm --no-deps -T --entrypoint "$1" orchestrator "${@:2}"; }
gvm_dc() { ( cd greenbone && docker compose -f docker-compose.yml -f docker-compose.override.yml "$@" ); }

gvm_init() {
  step "Greenbone (GVM): downloading and initialising"
  dc build orchestrator >/dev/null || { manual "Greenbone: the orchestrator image could not be built; fix that, then run ./setup.sh --gvm-init"; return 0; }
  # ./greenbone may have been created by Docker as root (bind mount) before this step: repair its owner through the container.
  if [ ! -w greenbone ]; then
    crun chown "$(id -u):$(id -g)" "$ASPM_HOME/greenbone" >/dev/null 2>&1 \
      || { manual "Greenbone: ./greenbone is not writable (owned by root). Run: sudo chown $USER greenbone   then: ./setup.sh --gvm-init"; return 0; }
  fi
  # the socket folder is owned by root on purpose (gvmd writes its socket there; the orchestrator runs as root)
  crun mkdir -p "$ASPM_HOME/greenbone/socket" >/dev/null 2>&1 || { manual "Greenbone: could not create ./greenbone/socket; see docs/TROUBLESHOOTING.md"; return 0; }
  if [ ! -f greenbone/docker-compose.yml ]; then
    if command -v curl >/dev/null; then curl -fsSL --retry 3 -o greenbone/docker-compose.yml "$GVM_URL" || true
    elif command -v wget >/dev/null; then wget -q -O greenbone/docker-compose.yml "$GVM_URL" || true; fi
    if [ ! -s greenbone/docker-compose.yml ]; then
      manual "Greenbone: download the official compose file into ./greenbone/docker-compose.yml (see docs/POST_INSTALL.md, section Greenbone), then run ./setup.sh --gvm-init"
      return 0
    fi
  fi
  dc run --rm --no-deps -T -w "$ASPM_HOME/greenbone" orchestrator \
     python /opt/aspm/make_override.py --host-dir "$ASPM_HOME/greenbone/socket" >/dev/null \
     || { manual "Greenbone: could not generate docker-compose.override.yml (docs/POST_INSTALL.md, Greenbone)"; return 0; }
  ok "compose file + socket override ready in ./greenbone"
  if $SKIP_GVM; then manual "Greenbone: first start not done (--skip-gvm-init). Run ./setup.sh --gvm-init when ready (large download, 30-90 min feed sync)"; return 0; fi
  say "  pulling Greenbone images (several GB) ..."
  retry 3 "Greenbone image pull" gvm_dc pull || { manual "Greenbone: image pull failed; retry ./setup.sh --gvm-init"; return 0; }
  gvm_dc up -d || { manual "Greenbone: the stack did not start (cd greenbone && docker compose logs); then ./setup.sh --gvm-init"; return 0; }
  say "  waiting for gvmd to accept commands (up to 15 min) ..."
  local i=0
  until gvm_dc exec -T -u gvmd gvmd gvmd --get-users >/dev/null 2>&1; do
    i=$((i+1)); [ $i -gt 90 ] && { manual "Greenbone: gvmd did not become ready; set the admin password by hand (docs/POST_INSTALL.md, Greenbone)"; return 0; }
    sleep 10
  done
  if gvm_dc exec -T -u gvmd gvmd gvmd --user=admin --new-password="$GVM_PASS" >/dev/null 2>&1; then
    ok "Greenbone admin password set"
  else
    manual "Greenbone: could not set the admin password; do it by hand (docs/POST_INSTALL.md, Greenbone) and put it in .env as GVM_PASS"
  fi
  warn "Greenbone is now loading its vulnerability feed (30-90+ minutes, several GB RAM). ASPM stops/starts it per scan; to free RAM meanwhile: ./aspmctl gvm-stop"
  manual "Greenbone: wait until the feeds are loaded before the first scan (Greenbone web UI 127.0.0.1:9392 > Administration > Feed Status = Current; see docs/POST_INSTALL.md)"
}

if $GVM_ONLY; then
  [ -f .env ] || die "run ./setup.sh first"
  in_list gvm "${ASPM_TOOLS-}" || die "GVM is not part of this installation (ASPM_TOOLS in .env)"
  SKIP_GVM=false; gvm_init || manual "Greenbone initialisation failed: see the messages above and docs/TROUBLESHOOTING.md"
  for m in "${MANUAL[@]:-}"; do [ -n "$m" ] && warn "$m"; done
  exit 0
fi

# ------------------------------------------------------------------ 1. preflight
step "1/8 Checking this machine"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ -z "${ASPM_ALLOW_SUDO:-}" ]; then
  die "do not run setup.sh with sudo: files would be owned by root and the 'aspm' command would be linked into root's home. Run it as your normal user (who must be in the 'docker' group: sudo usermod -aG docker $SUDO_USER, then log in again). Override: ASPM_ALLOW_SUDO=1"
fi
[ "$(id -u)" -eq 0 ] && warn "running as root: fine on a dedicated server, but a normal user in the 'docker' group is cleaner"
command -v docker >/dev/null || die "docker is not installed (https://docs.docker.com/engine/install/)"
docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon: is it running, and is your user in the 'docker' group? (sudo usermod -aG docker \$USER, then log in again)"
CV=$(docker compose version --short 2>/dev/null || true); CV=${CV#v}
[ -n "$CV" ] || die "the Docker Compose plugin is missing (docker compose version)"
CMAJ=${CV%%.*}; CMIN=${CV#*.}; CMIN=${CMIN%%.*}
{ [ "$CMAJ" -gt 2 ] || { [ "$CMAJ" -eq 2 ] && [ "$CMIN" -ge 24 ]; }; } || die "Docker Compose $CV is too old: 2.24 or newer is needed"
if command -v systemctl >/dev/null 2>&1 && [ "$( { systemctl is-enabled docker 2>/dev/null || true; } )" = disabled ]; then
  warn "the Docker service is not enabled at boot: after a reboot nothing would start by itself"
  manual "Start Docker automatically at boot: sudo systemctl enable docker (containers are set to restart on their own once Docker is up)"
fi
ok "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?'), compose $CV"
MEM_GB=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo 0)
ok "RAM: ${MEM_GB} GB"

# ------------------------------------------------------------------ 2. scan policy
step "2/8 Authorisation"
say "ASPM actively scans the systems you register. Scanning systems you do not own or are not authorised"
say "to test can be illegal. Only tag assets you are allowed to scan."
if $YES; then
  $ACCEPT || die "with --yes you must also pass --accept-scan-policy to confirm you are authorised to scan your targets"
else
  ask_yn _ack "I will only scan systems I own or am authorised to test" n
  [ "$_ack" = y ] || die "aborted"
fi

# ------------------------------------------------------------------ 3. what to install
step "3/8 What do you want to install?"
if [ -z "$PROFILE" ] && [ -n "${ASPM_TOOLS+x}" ]; then PROFILE=custom; fi
if [ -z "$PROFILE" ]; then
  if $YES; then PROFILE=full; else
    say "  1) Full package  - DefectDojo + Dependency-Track + every scanner  [default]"
    say "  2) Custom        - you choose each component"
    say "  3) Minimal       - DefectDojo + orchestrator only; you add scanners yourself later (docs/ADDING_TOOLS.md)"
    ask _p "Choice" 1
    case "$_p" in 1) PROFILE=full ;; 2) PROFILE=custom ;; 3) PROFILE=minimal ;; *) die "choose 1, 2 or 3" ;; esac
  fi
fi
DOJO_MODE=${DOJO_MODE:-bundled}; DT_MODE=${DT_MODE:-bundled}
case "$PROFILE" in
  full)    ASPM_TOOLS=$CATALOG; DOJO_MODE=bundled; DT_MODE=bundled ;;
  minimal) ASPM_TOOLS=""; DOJO_MODE=bundled; DT_MODE=none ;;
  custom)
    if [ -z "${ASPM_TOOLS+x}" ] || ! $YES; then
      ask_dojo=${DOJO_MODE}
      if [ -n "$EXT_DOJO_URL" ]; then DOJO_MODE=external; DOJO_URL=$EXT_DOJO_URL
      elif ! $YES; then
        ask _dm "DefectDojo: install it here (bundled) or use an existing one (external)?" "$ask_dojo"
        case "$_dm" in bundled|external) DOJO_MODE=$_dm ;; *) die "answer bundled or external" ;; esac
      fi
      if $NO_DT; then DT_MODE=none
      elif ! $YES; then
        ask _dt "Dependency-Track (component/SBOM tracking): bundled, external or none?" "$DT_MODE"
        case "$_dt" in bundled|external|none) DT_MODE=$_dt ;; *) die "answer bundled, external or none" ;; esac
      fi
      if ! $YES; then
        if $CAT_OK; then pick_tools
        else
          warn "the tool catalogue could not be read (python3 or docker missing?): offering the shipped tools only"
          say "  Scanners (answer y/n):"
          sel=""
          for t in ${CATALOG//,/ }; do
            d=n; in_list "$t" "${ASPM_TOOLS-$CATALOG}" && d=y
            say "    $t: $(tool_desc "$t")"
            _t=""; ask_yn _t "    install $t?" "$d"
            [ "$_t" = y ] && sel+="${sel:+,}$t"
          done
          ASPM_TOOLS=$sel
        fi
      fi
    fi
    ASPM_TOOLS=${ASPM_TOOLS-$CATALOG}
    ;;
  *) die "--profile must be full, minimal or custom" ;;
esac
[ -n "$EXT_DOJO_URL" ] && { DOJO_MODE=external; DOJO_URL=$EXT_DOJO_URL; }
$NO_DT && DT_MODE=none
if [ -n "$ASPM_TOOLS" ]; then
  if $CAT_OK; then
    _norm=$("$PYCAT" select "$ASPM_TOOLS") || die "invalid tool selection '$ASPM_TOOLS' (see ./aspmctl catalog)"
    ASPM_TOOLS=$(printf '%s' "$_norm" | paste -sd, -)
  else
    for t in ${ASPM_TOOLS//,/ }; do [ -f "tools-available/$t.yml" ] || die "unknown tool '$t' (available: $CATALOG)"; done
  fi
fi
ok "DefectDojo: $DOJO_MODE | Dependency-Track: $DT_MODE | scanners: ${ASPM_TOOLS:-none}"

# ------------------------------------------------------------------ 4. parameters
step "4/8 Settings"
DEF_TZ=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)
ask TZ "Time zone (scan windows, schedules and reports use it)" "$DEF_TZ"
ask ASPM_DATA_DIR "Folder for scan results and the orchestrator database" "$ASPM_HOME/data"
case "$ASPM_DATA_DIR" in /*) ;; *) die "the data folder must be an absolute path" ;; esac
need_safe ASPM_DATA_DIR "$ASPM_DATA_DIR"
[ "$ASPM_DATA_DIR" = "$ASPM_HOME/data" ] || warn "data folder outside the repo: it is mounted at the same path in the orchestrator container"
ask_yn _expose "Make DefectDojo / Dependency-Track reachable from other machines? (n = this machine only; use an SSH tunnel or reverse proxy)" "$([ "${DD_BIND:-127.0.0.1}" = 0.0.0.0 ] && echo y || echo n)"
if [ "$_expose" = y ]; then
  DD_BIND=0.0.0.0; DT_BIND=0.0.0.0
  # Best guess = the address of the interface that has the default route (not docker/VM-internal ones). It is only a
  # guess: the Dependency-Track page calls its API from YOUR BROWSER, so this must be the address you type in the browser.
  _guess=$( { ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}'; } || true )
  [ -n "$_guess" ] || _guess=$( { hostname -I 2>/dev/null | awk '{print $1}'; } || true )
  say "  Addresses of THIS server (the machine running ASPM): $( { hostname -I 2>/dev/null | xargs; } || true )"
  say "  Do NOT enter the address of the computer you browse from."
  ask BROWSER_HOST "Address (name or IP) of THIS SERVER, as typed in your browser's address bar" "${BROWSER_HOST:-$_guess}"
  [ "$BROWSER_HOST" = localhost ] && warn "'localhost' only works from this machine itself"
  # A literal IPv4 that is not one of this machine's addresses usually means a copied .env from another machine
  if [[ "$BROWSER_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ! { hostname -I 2>/dev/null || true; } | tr ' ' '\n' | grep -qx "$BROWSER_HOST"; then
    warn "$BROWSER_HOST is not an address of this machine ($( { hostname -I 2>/dev/null | xargs; } || true )). Fine behind NAT/DNS/a proxy; otherwise Dependency-Track's login will not work. Re-run with the right address if unsure."
  fi
  warn "Both UIs will listen on all interfaces over plain HTTP: put a firewall or TLS reverse proxy in front (docs/SECURITY.md)"
else DD_BIND=127.0.0.1; DT_BIND=127.0.0.1; BROWSER_HOST=localhost; fi
DD_PORT=${DD_PORT:-8080}; DT_API_PORT=${DT_API_PORT:-8081}; DT_UI_PORT=${DT_UI_PORT:-8082}
if ! $YES; then
  ask_yn _ports "Change the default ports (DefectDojo $DD_PORT, Dependency-Track API $DT_API_PORT / UI $DT_UI_PORT)?" n
  if [ "$_ports" = y ]; then ask DD_PORT "DefectDojo port" "$DD_PORT"; ask DT_API_PORT "Dependency-Track API port" "$DT_API_PORT"; ask DT_UI_PORT "Dependency-Track UI port" "$DT_UI_PORT"; fi
fi
if [ "$DOJO_MODE" = bundled ]; then
  # Official DefectDojo compose pulls via registry.defectdojo.com, which logs pulls (IP, image) and may be used
  # for marketing contact. We default to Docker Hub; change DD_IMAGE_REGISTRY in .env if you prefer.
  DD_IMAGE_REGISTRY=${DD_IMAGE_REGISTRY:-docker.io}
fi
for p in $([ "$DOJO_MODE" = bundled ] && echo "$DD_PORT") $([ "$DT_MODE" = bundled ] && echo "$DT_API_PORT $DT_UI_PORT"); do
  if command -v ss >/dev/null && ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$p\$"; then
    $EXISTING || warn "port $p is already in use on this machine: change it or the start will fail"
  fi
done

# resource sanity
need=4; [ "$DT_MODE" = bundled ] && need=12
if [ "$MEM_GB" -gt 0 ] && [ "$MEM_GB" -lt "$need" ]; then
  warn "this machine has ${MEM_GB} GB RAM; ${need} GB or more is recommended for this selection. Concurrency is set to 1 to limit the damage."
  CONCURRENCY=${CONCURRENCY:-1}
fi
CONCURRENCY=${CONCURRENCY:-2}

# bundled DefectDojo / external
if [ "$DOJO_MODE" = bundled ]; then
  DOJO_URL="http://defectdojo:8080"; DOJO_VERIFY_TLS=true
  DD_ADMIN_USER=${DD_ADMIN_USER:-admin}
  DD_ADMIN_PASSWORD=${DD_ADMIN_PASSWORD:-$(gen_pw)}
  $YES || { ask_secret DD_ADMIN_PASSWORD "DefectDojo admin password (empty = keep/generate)"; }
  need_safe DD_ADMIN_PASSWORD "$DD_ADMIN_PASSWORD"
  ASPM_MANAGE_ASSETS=${ASPM_MANAGE_ASSETS:-y}
  ask_yn ASPM_MANAGE_ASSETS "Let ASPM create and edit assets from the command line (aspm assets add ...)? Its Dojo service account then gets the Maintainer role instead of Writer" "$ASPM_MANAGE_ASSETS"
  DD_DATABASE_PASSWORD=${DD_DATABASE_PASSWORD:-$(rand_alnum 32)}
  DD_SECRET_KEY=${DD_SECRET_KEY:-$(rand_alnum 50)}
  DD_CREDENTIAL_AES_256_KEY=${DD_CREDENTIAL_AES_256_KEY:-$(rand_alnum 32)}
else
  ask DOJO_URL "URL of your DefectDojo (no trailing slash)" "${DOJO_URL-}"
  [ -n "$DOJO_URL" ] || die "an external DefectDojo needs its URL (--external-dojo URL)"
  DOJO_URL=${DOJO_URL%/}
  ask_yn _tls "Verify its TLS certificate?" "$([ "${DOJO_VERIFY_TLS:-true}" = false ] && echo n || echo y)"; [ "$_tls" = y ] && DOJO_VERIFY_TLS=true || DOJO_VERIFY_TLS=false
  ask_secret DOJO_TOKEN "API token of a Dojo service account (global role Writer)"
  [ -n "${DOJO_TOKEN-}" ] || die "an external DefectDojo needs an API token (DOJO_TOKEN)"
fi
DOJO_URL_FOR_DT=$DOJO_URL

# Dependency-Track
case "$DT_MODE" in
  bundled)
    DT_URL="http://dtrack-apiserver:8080"
    DT_ADMIN_PASSWORD=${DT_ADMIN_PASSWORD:-$(gen_pw)}
    $YES || ask_secret DT_ADMIN_PASSWORD "Dependency-Track admin password (empty = keep/generate)"
    need_safe DT_ADMIN_PASSWORD "$DT_ADMIN_PASSWORD"
    DT_DB_PASSWORD=${DT_DB_PASSWORD:-$(rand_alnum 32)}
    DT_API_MEM=${DT_API_MEM:-$([ "$MEM_GB" -ge 16 ] && echo 6g || echo 4g)}
    DT_API_BASE_URL="http://$BROWSER_HOST:$DT_API_PORT"
    DT_OSV_ALL=${DT_OSV_ALL:-y}
    ask_yn DT_OSV_ALL "Enable Google OSV advisories for ALL ecosystems in Dependency-Track? (more findings; the first sync downloads several GB)" "$DT_OSV_ALL"
    ;;
  external)
    ask DT_URL "URL of your Dependency-Track API (no trailing slash)" "${DT_URL-}"; DT_URL=${DT_URL%/}
    ask_secret DT_TOKEN "Dependency-Track API key (permissions BOM_UPLOAD, PROJECT_CREATION_UPLOAD, VIEW_PORTFOLIO, PORTFOLIO_MANAGEMENT)"
    [ -n "${DT_TOKEN-}" ] || die "an external Dependency-Track needs an API key (DT_TOKEN)" ;;
esac

# alerts + reports
step "5/8 Alerts and reports (optional: press Enter to skip)"
ask SMTP_HOST "SMTP server for alert and report e-mails (empty = no e-mail)" "${SMTP_HOST-}"
if [ -n "$SMTP_HOST" ]; then
  ask SMTP_PORT "SMTP port (587 STARTTLS, 465 SSL, 25 relay)" "${SMTP_PORT:-587}"
  case "$SMTP_PORT" in ''|*[!0-9]*) die "SMTP port must be a number" ;; esac
  _defsec=starttls; [ "$SMTP_PORT" = 465 ] && _defsec=ssl
  ask SMTP_SECURITY "Encryption: starttls (usual for 587), ssl (usual for 465) or none (internal relay)" "${SMTP_SECURITY:-$_defsec}"
  case "$SMTP_SECURITY" in starttls|ssl) ;; none) warn "no encryption: mail (and the password, if any) travels in clear text" ;; *) die "encryption: starttls, ssl or none" ;; esac
  ask SMTP_USER "SMTP user (empty if none)" "${SMTP_USER-}"
  [ -n "$SMTP_USER" ] && ask_secret SMTP_PASSWORD "SMTP password"
  ask SMTP_SENDER "Sender address" "${SMTP_SENDER:-${SMTP_USER:-aspm@localhost}}"
  need_safe SMTP_PASSWORD "${SMTP_PASSWORD-}"
else SMTP_PORT=587; SMTP_SECURITY=starttls; SMTP_USER=""; SMTP_PASSWORD=""; SMTP_SENDER=""; fi
# Administrators: one list for everything (DefectDojo notifications, Dependency-Track alerts, ASPM's own alerts)
ADMIN_EMAILS=${ADMIN_EMAILS:-${ALERT_TO-}}
say "  The administrators receive: DefectDojo notifications (new scan results, SLA breaches), Dependency-Track alerts"
say "  (new vulnerabilities, policy violations, errors) and ASPM's own alerts (failed scans, stale data)."
ask ADMIN_EMAILS "Administrator e-mail address(es), comma separated (empty = none yet)" "$ADMIN_EMAILS"
ADMIN_EMAILS=$(printf '%s' "$ADMIN_EMAILS" | sed 's/[[:space:]]//g')
if [ -n "$ADMIN_EMAILS" ]; then
  valid_email_list "$ADMIN_EMAILS" || die "administrator e-mail: invalid address in '$ADMIN_EMAILS'"
  DD_ADMIN_MAIL=${ADMIN_EMAILS%%,*}            # the built-in DefectDojo admin account carries the first address
  [ -n "$SMTP_HOST" ] || warn "administrator addresses are recorded, but no mail is sent until an SMTP server is configured (re-run ./setup.sh)"
fi
ALERT_TO=$ADMIN_EMAILS
ask_yn REPORT_ENABLED "Send the executive PDF report automatically?" "${REPORT_ENABLED:-n}"
if [ "$REPORT_ENABLED" = y ]; then
  [ -n "$SMTP_HOST" ] || die "reports are e-mailed: configure an SMTP server first"
  ask REPORT_RECIPIENTS "Report recipients (comma separated)" "${REPORT_RECIPIENTS-}"
  [ -n "$REPORT_RECIPIENTS" ] && valid_email_list "$REPORT_RECIPIENTS" || die "REPORT_RECIPIENTS: give at least one valid e-mail address"
  ask REPORT_LANGS "Report languages: en, fr or en,fr" "${REPORT_LANGS:-en}"
  ask REPORT_CADENCE "Report cadence: quarterly or monthly" "${REPORT_CADENCE:-quarterly}"
else REPORT_RECIPIENTS=""; REPORT_LANGS=${REPORT_LANGS:-en}; REPORT_CADENCE=${REPORT_CADENCE:-quarterly}; fi
case "$REPORT_CADENCE" in quarterly|monthly) ;; *) die "report cadence must be quarterly or monthly" ;; esac
for l in ${REPORT_LANGS//,/ }; do case "$l" in en|fr) ;; *) die "report languages: only en and fr exist (add more in templates/report/)" ;; esac; done

# tool-specific
if in_list wpscan "$ASPM_TOOLS"; then
  step "WPScan"; say "  Free token: https://wpscan.com/profile (about 25 API requests per day; without it no vulnerability data)"
  ask_secret WPSCAN_API_TOKEN "WPScan API token"; need_safe WPSCAN_API_TOKEN "${WPSCAN_API_TOKEN-}"
  [ -n "${WPSCAN_API_TOKEN-}" ] || manual "WPScan: add your free API token as WPSCAN_API_TOKEN in .env, then ./aspmctl up (docs/POST_INSTALL.md, WPScan)"
fi
if in_list trivy "$ASPM_TOOLS"; then
  ask_secret GITHUB_TOKEN "GitHub fine-grained token (read-only Contents) for scanning PRIVATE repos (optional)"; need_safe GITHUB_TOKEN "${GITHUB_TOKEN-}"
fi
WAZUH_CA_SRC=${WAZUH_CA_SRC-}
if in_list wazuh "$ASPM_TOOLS"; then
  step "Wazuh (your existing Wazuh server; ASPM only reads its vulnerability data)"
  ask WAZUH_INDEXER_URL "Wazuh indexer URL, e.g. https://10.0.0.5:9200 (empty = configure later)" "${WAZUH_INDEXER_URL-}"
  if [ -n "$WAZUH_INDEXER_URL" ]; then
    ask WAZUH_USER "Read-only indexer user" "${WAZUH_USER-}"; ask_secret WAZUH_PASS "Its password"; need_safe WAZUH_PASS "${WAZUH_PASS-}"
    ask WAZUH_TLS "TLS: verify (public CA), ca (give the CA file) or insecure (self-signed, weaker)" "${WAZUH_TLS:-ca}"
    case "$WAZUH_TLS" in
      verify|insecure) ;;
      ca) WAZUH_CA_SRC=${WAZUH_CA_SRC-}; ask WAZUH_CA_SRC "Path of the root CA .pem on this machine (Enter = keep the one already installed)" "$WAZUH_CA_SRC"
          if [ -z "$WAZUH_CA_SRC" ] && [ -f secrets/wazuh-ca.pem ]; then :; else [ -f "$WAZUH_CA_SRC" ] || die "CA file not found: '$WAZUH_CA_SRC'"; fi ;;
      *) die "TLS: verify, ca or insecure" ;;
    esac
  else
    WAZUH_TLS=${WAZUH_TLS:-insecure}; manual "Wazuh: set WAZUH_INDEXER_URL, WAZUH_USER, WAZUH_PASS in .env, then ./aspmctl up (docs/POST_INSTALL.md, Wazuh)"
  fi
fi
if in_list gvm "$ASPM_TOOLS"; then GVM_USER=${GVM_USER:-admin}; GVM_PASS=${GVM_PASS:-$(gen_pw)}; fi

# ------------------------------------------------------------------ 6. write files
step "6/8 Writing configuration"
umask 077
[ -f .env ] && cp .env ".env.bak-$TS"
COMPOSE_FILE="docker-compose.yml"
[ "$DOJO_MODE" = bundled ] && COMPOSE_FILE+=":compose/defectdojo.yml"
[ "$DT_MODE" = bundled ] && COMPOSE_FILE+=":compose/dependency-track.yml"
in_list gvm "$ASPM_TOOLS" && COMPOSE_FILE+=":compose/gvm.yml"
COMPOSE_PROJECT_NAME=aspm
DD_SITE_URL="http://$BROWSER_HOST:$DD_PORT"
ENV_KEYS=(COMPOSE_PROJECT_NAME COMPOSE_FILE ASPM_HOME ASPM_DATA_DIR TZ ASPM_TOOLS DOJO_MODE DT_MODE
  DOJO_URL DOJO_VERIFY_TLS DD_BIND DT_BIND BROWSER_HOST DD_PORT DT_API_PORT DT_UI_PORT DD_SITE_URL DD_IMAGE_REGISTRY
  DD_ADMIN_USER DD_ADMIN_PASSWORD DD_DATABASE_PASSWORD DD_SECRET_KEY DD_CREDENTIAL_AES_256_KEY DOJO_TOKEN
  DT_URL DT_ADMIN_PASSWORD DT_DB_PASSWORD DT_API_MEM DT_API_BASE_URL DT_TOKEN
  CONCURRENCY SMTP_HOST SMTP_PORT SMTP_SECURITY SMTP_USER SMTP_PASSWORD SMTP_SENDER ADMIN_EMAILS DT_OSV_ALL ASPM_MANAGE_ASSETS
  REPORT_ENABLED REPORT_RECIPIENTS REPORT_LANGS REPORT_CADENCE
  WPSCAN_API_TOKEN GITHUB_TOKEN TRIVY_USERNAME TRIVY_PASSWORD DD_ALLOWED_HOSTS DD_ADMIN_MAIL WAZUH_INDEXER_URL WAZUH_USER WAZUH_PASS WAZUH_TLS GVM_USER GVM_PASS
  ASPM_VERSION DD_VERSION DD_POSTGRES_IMAGE DD_VALKEY_IMAGE DT_APISERVER_IMAGE DT_FRONTEND_IMAGE DT_POSTGRES_IMAGE
  PYTHON_IMAGE DOCKER_CLI_IMAGE)
write_env() {
  {
    echo "# Written by setup.sh on $TS. Contains SECRETS: never commit, keep mode 600."
    echo "# Re-run ./setup.sh to change settings; versions come from versions.env."
    for k in "${ENV_KEYS[@]}"; do
      v=${!k-}; need_safe "$k" "$v"
      printf "%s='%s'\n" "$k" "$v"
    done
  } >.env.new && mv .env.new .env && chmod 600 .env
}
mkdir -p "$ASPM_DATA_DIR" config tools secrets dojo/extra_settings
in_list gvm "$ASPM_TOOLS" && { mkdir -p greenbone || warn "cannot create ./greenbone here"; }
write_env; ok ".env written (mode 600)"

# active scanner manifests (tools/): the shipped ones are copied as is, catalogue ones get a few automatic adjustments.
# Never overwrites a manifest you already have (your edits are safe).
if [ -n "$ASPM_TOOLS" ]; then
  if $CAT_OK; then
    "$PYCAT" split >/dev/null 2>&1 || warn "could not regenerate tools-catalog/ (not needed to run)"
    ENABLE_OUT=$("$PYCAT" enable ${ASPM_TOOLS//,/ }) || true
    while IFS= read -r line; do
      case "$line" in
        ENABLED\ *)  ok "tools/${line#ENABLED }.yml enabled" ;;
        KEPT\ *)     ok "tools/${line#KEPT }.yml already present: kept" ;;
        ERROR\ *|WARN\ *) warn "${line#* }" ;;
        UNPINNED\ *) UNPINNED_LIST+=("${line#UNPINNED }") ;;
        NOTE\ *)     TOOL_NOTES+=("${line#NOTE }") ;;
        SECRET\ *)   read -r _ _t _v <<<"$line"; NEED_SECRETS+=("$_v:$_t") ;;
        OPT\ *)      read -r _ _t _v <<<"$line"; OPTS_NEEDED+=("$_t $_v") ;;
      esac
    done <<<"$ENABLE_OUT"
  else
    for t in ${ASPM_TOOLS//,/ }; do
      if [ -f "tools/$t.yml" ]; then ok "tools/$t.yml already present: kept"; else cp "tools-available/$t.yml" "tools/$t.yml"; ok "tools/$t.yml enabled"; fi
    done
  fi
fi

# credentials the enabled catalogue tools need (SONAR_TOKEN, NVD_API_KEY ...): asked once, stored in secrets/tools.env
for _pair in "${NEED_SECRETS[@]:-}"; do
  [ -n "$_pair" ] || continue
  _var=${_pair%%:*}; _tool=${_pair#*:}
  [[ "$_var" =~ ^[A-Z][A-Z0-9_]*$ ]] || { warn "$_tool: ignoring odd secret name '$_var'"; continue; }
  case "$_var" in PATH|HOME|SHELL|USER|TZ|HOSTNAME|ASPM_*|COMPOSE_*|DOCKER_*|LD_*|PYTHON*)
    warn "$_tool: secret name $_var is reserved; rename it in tools/$_tool.yml"; continue ;; esac
  _cur=${TOOLSEC[$_var]-}; [ -n "$_cur" ] || _cur=${!_var-}
  if ! $YES; then
    read -rs -p "$_tool needs $_var [Enter = $([ -n "$_cur" ] && echo keep current || echo skip for now)]: " _ans || _ans=""; echo
    [ -n "$_ans" ] && _cur=$_ans
  fi
  if [ -n "$_cur" ]; then need_safe "$_var" "$_cur"; TOOLSEC[$_var]=$_cur
  else MISSING_SEC[$_tool]="${MISSING_SEC[$_tool]:+${MISSING_SEC[$_tool]}, }$_var"; fi
done
for _t in $(printf '%s\n' "${!MISSING_SEC[@]}" | sort); do
  manual "$_t needs: ${MISSING_SEC[$_t]}  ->  add NAME='value' lines to secrets/tools.env, then ./aspmctl up"
done
if [ ${#TOOLSEC[@]} -gt 0 ]; then
  { for _k in $(printf '%s\n' "${!TOOLSEC[@]}" | sort); do printf "%s='%s'\n" "$_k" "${TOOLSEC[$_k]}"; done; } >secrets/tools.env
  chmod 600 secrets/tools.env; ok "secrets/tools.env written (mode 600)"
fi
if [ ${#UNPINNED_LIST[@]} -gt 0 ]; then
  manual "Pin the image version of: ${UNPINNED_LIST[*]}  ->  ./aspmctl pin <tool> <version>  (a tool is not scanned until it is pinned; use a version at least 2 weeks old)"
fi
for _o in "${OPTS_NEEDED[@]:-}"; do
  [ -n "$_o" ] || continue
  read -r _t _k <<<"$_o"
  manual "$_t needs the per-asset option ${_k} in the product's ---aspm--- block, e.g.  ${_k%%.*}: {${_k#*.}: <value>}"
done
[ -n "$WAZUH_CA_SRC" ] && { cp "$WAZUH_CA_SRC" secrets/wazuh-ca.pem; chmod 644 secrets/wazuh-ca.pem; }

# DefectDojo e-mail transport (DD_EMAIL_URL), only when SMTP was given. Schemes: smtp+tls (STARTTLS), smtp+ssl (implicit TLS), smtp (none).
# User name and password are percent-encoded (me@gmail.com -> me%40gmail.com). Who receives notifications is set by `aspm bootstrap`.
rm -f dojo/extra.env
if [ "$DOJO_MODE" = bundled ] && [ -n "$SMTP_HOST" ]; then
  case "$SMTP_SECURITY" in ssl) _scheme=smtp+ssl ;; starttls) _scheme=smtp+tls ;; *) _scheme=smtp ;; esac
  _auth=""; [ -n "$SMTP_USER" ] && _auth="$(urlenc "$SMTP_USER"):$(urlenc "${SMTP_PASSWORD-}")@"
  printf 'DD_EMAIL_URL=%s://%s%s:%s\n' "$_scheme" "$_auth" "$SMTP_HOST" "$SMTP_PORT" >dojo/extra.env
  chmod 600 dojo/extra.env
fi

# config/aspm.yml
[ -f config/aspm.yml ] && cp config/aspm.yml "config/aspm.yml.bak-$TS"
{
cat <<EOF
# Generated by setup.sh on $TS. Safe to edit; re-running setup.sh rewrites it (a .bak is kept).
# Secrets are NOT stored here: they come from the environment (.env).
dojo:
  url: "$DOJO_URL"
  token_env: DOJO_TOKEN
  verify_tls: $DOJO_VERIFY_TLS
EOF
if [ "$DT_MODE" != none ]; then
cat <<EOF

dtrack:
  url: "$DT_URL"
  token_env: DT_TOKEN
  defectdojo:
    enabled: true
    engagement: dependency-track-prod
EOF
fi
if in_list wazuh "$ASPM_TOOLS"; then
cat <<EOF

wazuh:
  indexer_url_secret: WAZUH_INDEXER_URL
EOF
case "${WAZUH_TLS:-insecure}" in
  ca) echo "  ca_cert: /app/secrets/wazuh-ca.pem" ;;
  verify) echo "  verify_tls: true" ;;
  *) echo "  verify_tls: false" ;;
esac
fi
if in_list gvm "$ASPM_TOOLS"; then
cat <<EOF

gvm:
  compose_dir: $ASPM_HOME/greenbone
  socket_path: $ASPM_HOME/greenbone/socket/gvmd.sock
  ready_timeout: 90m
EOF
fi
cat <<EOF

# Default scan intervals per tool (a tool's manifest may also carry a 'cadence:'; this list wins).
cadence_defaults:
  nuclei: 3d
  zap: 14d
  wpscan: 7d
  trivy: 7d
  gvm: 14d
  wazuh: 1d

scheduler:
  tick: 5m
  assets_sync: 30m
  timezone: $TZ

concurrency:
  global: $CONCURRENCY
  per_tool: {zap: 1, gvm: 1}
  exclusive: [[zap, gvm]]

retention:
  raw_outputs_days: 14
  run_history_days: 180

enrichment:
  run_at: "06:00"
  sync_severity: true   # a finding's severity follows its prio:p* tag (P1 Critical ... P5 Info); false = only the tag
EOF
if [ -n "$SMTP_HOST" ]; then
cat <<EOF

notify:
  smtp: {host: "$SMTP_HOST", port: $SMTP_PORT, ssl: $([ "$SMTP_SECURITY" = ssl ] && echo true || echo false), starttls: $([ "$SMTP_SECURITY" = starttls ] && echo true || echo false), user_env: SMTP_USER, password_env: SMTP_PASSWORD}
  sender: "$SMTP_SENDER"
  to: $(yaml_list "$ALERT_TO")
EOF
fi
cat <<EOF

report:
  cadence: $REPORT_CADENCE
  languages: $(yaml_list "$REPORT_LANGS")
  recipients: $(yaml_list "$REPORT_RECIPIENTS")
  schedule: $([ "$REPORT_ENABLED" = y ] && echo true || echo false)
  day: 2
  run_at: "07:00"

paths:
  data_dir: $ASPM_DATA_DIR
  tools_dir: tools
  secrets_file: secrets/credentials.yml
EOF
} >config/aspm.yml
ok "config/aspm.yml written"

if $NO_START; then
  say; ok "Configuration written. Nothing was started (--no-start). Next: docker compose up -d"; exit 0
fi

# ------------------------------------------------------------------ 7. pull, start, bootstrap
step "7/8 Pulling images and starting"
docker compose config -q || die "docker compose rejected the generated configuration (see the message above)"
if ! $SKIP_PULL; then
  # pulls resume: layers already downloaded are kept, so retrying is cheap (typical cause: flaky network, IPv6 without a route)
  retry 5 "image pull" docker compose pull --ignore-buildable || die "image pull kept failing. Check network access (IPv6?) and the tags in versions.env (docs/TROUBLESHOOTING.md), then re-run ./setup.sh"
  for t in ${ASPM_TOOLS//,/ }; do
    for img in $(grep -hE '^\s*image:\s' "tools/$t.yml" | grep -v ':PIN' | sed -E 's/^\s*image:\s*"?([^"# ]+)"?.*/\1/' | sort -u); do
      say "  pulling scanner image $img"; retry 3 "pull $img" docker pull -q "$img" >/dev/null || warn "could not pull $img (it will be pulled on first use)"
    done
  done
fi
docker compose build orchestrator >/dev/null || die "building the orchestrator image failed (docs/TROUBLESHOOTING.md)"
ok "orchestrator image built"
SERVICES=$(docker compose config --services | grep -vx orchestrator || true)
# One container at a time on purpose: DefectDojo's containers share a fresh volume that Docker seeds from the image on first
# use, and creating them in parallel races ("failed to mkdir ... file exists"). Retrying also covers other transient errors.
[ -n "$SERVICES" ] && { COMPOSE_PARALLEL_LIMIT=1 retry 3 "starting containers" docker compose up -d $SERVICES || die "containers did not start; see the error above and docs/TROUBLESHOOTING.md. Re-running ./setup.sh is safe"; }
ok "containers started${SERVICES:+: $(echo $SERVICES | tr '\n' ' ')}"

step "Configuring DefectDojo and Dependency-Track (first start can take several minutes)"
BOOT_OUT="$ASPM_DATA_DIR/bootstrap.env"; rm -f "$BOOT_OUT"
export BOOTSTRAP_DOJO_ADMIN_USER="${DD_ADMIN_USER:-admin}" BOOTSTRAP_DOJO_ADMIN_PASSWORD="${DD_ADMIN_PASSWORD-}" BOOTSTRAP_DT_ADMIN_PASSWORD="${DT_ADMIN_PASSWORD-}"
export DOJO_TOKEN="${DOJO_TOKEN-}" DT_TOKEN="${DT_TOKEN-}"
BARGS=(--dojo-url "$DOJO_URL" --env-out "$BOOT_OUT")
[ "$DOJO_MODE" = external ] && { BARGS+=(--no-service-account); [ "$DOJO_VERIFY_TLS" = false ] && BARGS+=(--insecure); unset BOOTSTRAP_DOJO_ADMIN_PASSWORD; }
[ "$DT_MODE" = bundled ] && BARGS+=(--dt-url "$DT_URL" --dojo-url-for-dt "$DOJO_URL_FOR_DT")
[ "${DT_OSV_ALL:-y}" = n ] && BARGS+=(--no-osv-all)
[ "$DOJO_MODE" = bundled ] && [ "${ASPM_MANAGE_ASSETS:-y}" = y ] && BARGS+=(--service-role Maintainer)
[ -n "$ADMIN_EMAILS" ] && BARGS+=(--admin-emails "$ADMIN_EMAILS")
if [ -n "$SMTP_HOST" ]; then
  BARGS+=(--smtp-host "$SMTP_HOST" --smtp-port "$SMTP_PORT" --smtp-security "$SMTP_SECURITY" --smtp-sender "${SMTP_SENDER:-}")
  export BOOTSTRAP_SMTP_USER="${SMTP_USER-}" BOOTSTRAP_SMTP_PASSWORD="${SMTP_PASSWORD-}"
fi
[ "$DT_MODE" = external ] && manual "Dependency-Track is external: configure its e-mail (Administration > Configuration > Email), alerts (Notifications > Alerts) and Google OSV (Vulnerability Sources) there"
BOOT_LOG=$(mktemp)
if ! docker compose run --rm --no-deps -T -e BOOTSTRAP_DOJO_ADMIN_USER -e BOOTSTRAP_DOJO_ADMIN_PASSWORD \
      -e BOOTSTRAP_DT_ADMIN_PASSWORD -e BOOTSTRAP_SMTP_USER -e BOOTSTRAP_SMTP_PASSWORD -e DOJO_TOKEN -e DT_TOKEN orchestrator aspm bootstrap run "${BARGS[@]}" 2>&1 | tee "$BOOT_LOG"; then
  die "bootstrap failed (message above). Fix it and re-run ./setup.sh (it is safe to repeat). Logs: docker compose logs"
fi
# The file was written by root inside the container (mode 600): read and delete it through the container,
# so this works for a normal user without sudo.
BOOT_TXT=$(crun cat "$BOOT_OUT" 2>/dev/null) || die "bootstrap produced no result file; see the output above"
crun rm -f "$BOOT_OUT" >/dev/null 2>&1 || true
DOJO_ADMIN_TOKEN=""
while IFS='=' read -r k v; do
  case "$k" in DOJO_TOKEN) DOJO_TOKEN=$v ;; DT_TOKEN) DT_TOKEN=$v ;; DOJO_ADMIN_TOKEN) DOJO_ADMIN_TOKEN=$v ;; esac
done <<<"$BOOT_TXT"
unset BOOT_TXT
while IFS= read -r line; do case "$line" in "  MANUAL: "*) manual "${line#  MANUAL: }" ;; esac; done <"$BOOT_LOG"
rm -f "$BOOT_LOG"
write_env; ok "tokens stored in .env"

if in_list gvm "$ASPM_TOOLS"; then gvm_init || manual "Greenbone initialisation failed: see the messages above, then ./setup.sh --gvm-init"; fi
retry 3 "starting the orchestrator" docker compose up -d orchestrator || die "the orchestrator did not start (docker compose logs orchestrator)"
ok "orchestrator started"

# ------------------------------------------------------------------ 8. verify
step "8/8 Checking the result"
sleep 5
if [ -n "$ASPM_TOOLS" ] && [ -n "${DOJO_TOKEN-}" ]; then
  say "  Checking the DefectDojo scan-type names used by your tool manifests ..."
  CHK_ARGS=(); [ "${DOJO_VERIFY_TLS:-true}" = false ] && CHK_ARGS+=(--insecure)
  CHK=$(docker compose run --rm --no-deps -T -e DOJO_URL="$DOJO_URL" -e DOJO_TOKEN orchestrator \
        python /opt/aspm/catalog.py --tools-dir /app/tools check-scan-types "${CHK_ARGS[@]}" 2>&1) && _chk=0 || _chk=$?
  case "$_chk" in
    0) ok "all scan-type names are known to this DefectDojo" ;;
    1) while IFS= read -r line; do case "$line" in UNKNOWN*) warn "$line"; manual "Dojo does not know this scan type: ${line#UNKNOWN  }. Edit dojo_scan_type in the tool's manifest (tools/<tool>.yml) to the closest name shown (Dojo's exact name is in its Import Scan dropdown)" ;; esac; done <<<"$CHK" ;;
    *) warn "could not check scan types: $(printf '%s' "$CHK" | tail -n 1)" ;;
  esac
fi
docker compose exec -T orchestrator aspm doctor || warn "aspm doctor reported problems (WARN lines are usually optional features)"
if [ -n "$DOJO_ADMIN_TOKEN" ]; then
  say; say "  DefectDojo compatibility test (creates and deletes a throw-away product; ~1 min) ..."
  if docker compose run --rm --no-deps -T -e DOJO_URL="$DOJO_URL" -e DOJO_TOKEN="$DOJO_ADMIN_TOKEN" orchestrator \
       python /opt/aspm/diagnostics/dojo_smoke_test.py >/tmp/aspm-smoke.$$ 2>&1; then
    ok "DefectDojo ${DD_VERSION:-} passes the ASPM API compatibility test (T1-T8)"
  else
    warn "the DefectDojo compatibility test reported failures:"; grep -E "FAIL" /tmp/aspm-smoke.$$ >&2 || tail -n 8 /tmp/aspm-smoke.$$ >&2
    manual "DefectDojo ${DD_VERSION:-}: the ASPM compatibility test failed (see above). Scans may still work, but check docs/TROUBLESHOOTING.md ('Compatibility test failed') before relying on it"
  fi
  rm -f /tmp/aspm-smoke.$$
fi
unset DOJO_ADMIN_TOKEN

# ------------------------------------------------------------------ `aspm` command usable from any folder
step "Installing the 'aspm' command"
BIN_DIR="${ASPM_BIN_DIR:-$HOME/.local/bin}"; LINK="$BIN_DIR/aspm"
_ln=""; ask_yn _ln "Install the 'aspm' command in $BIN_DIR so you can run it from any folder?" y
if [ "$_ln" = y ]; then
  mkdir -p "$BIN_DIR"
  if [ -e "$LINK" ] && [ "$(readlink -f "$LINK")" != "$ASPM_HOME/aspmctl" ]; then
    warn "$LINK already exists and is something else (an older ASPM launcher?): left untouched"
    manual "Replace the old launcher: ln -sf $ASPM_HOME/aspmctl $LINK"
  else
    ln -sf "$ASPM_HOME/aspmctl" "$LINK"; ok "$LINK -> $ASPM_HOME/aspmctl  (try: aspm doctor)"
    case ":$PATH:" in *":$BIN_DIR:"*) ;; *) manual "Add $BIN_DIR to your PATH (e.g. echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.bashrc), then open a new shell" ;; esac
  fi
fi

# ------------------------------------------------------------------ summary
SUM=INSTALL_SUMMARY.md
{
echo "# ASPM installation summary ($TS)"
echo
echo "Generated by setup.sh. Contains no passwords (they are in .env)."
echo
echo "| Component | Mode | Address |"; echo "|---|---|---|"
if [ "$DOJO_MODE" = bundled ]; then echo "| DefectDojo $DD_VERSION | bundled | $DD_SITE_URL (user \`${DD_ADMIN_USER}\`) |"; else echo "| DefectDojo | external | $DOJO_URL |"; fi
case "$DT_MODE" in bundled) echo "| Dependency-Track | bundled | http://$BROWSER_HOST:$DT_UI_PORT (user \`admin\`) |" ;; external) echo "| Dependency-Track | external | $DT_URL |" ;; *) echo "| Dependency-Track | not installed | |" ;; esac
echo "| Scanners | tools/*.yml | ${ASPM_TOOLS:-none (add your own: docs/ADDING_TOOLS.md)} |"
echo
echo "## Still to do by hand"
if [ ${#MANUAL[@]} -eq 0 ]; then echo "Nothing is required. Start with docs/USER_GUIDE.md."; else for m in "${MANUAL[@]}"; do echo "- $m"; done; fi
echo
if [ ${#TOOL_NOTES[@]} -gt 0 ]; then
  echo; echo "## Notes from the tool catalogue (read before the first scan)"
  for n in "${TOOL_NOTES[@]}"; do echo "- $n"; done
fi
echo
echo "Next: read docs/POST_INSTALL.md (first steps), then docs/USER_GUIDE.md."
} >"$SUM"

say; step "Done"
[ "$DOJO_MODE" = bundled ] && say "  DefectDojo        $DD_SITE_URL      login: ${DD_ADMIN_USER:-admin} / (password: grep DD_ADMIN_PASSWORD .env)"
[ "$DT_MODE" = bundled ] && say "  Dependency-Track  http://$BROWSER_HOST:$DT_UI_PORT      login: admin / (password: grep DT_ADMIN_PASSWORD .env)"
if [ "$DD_BIND" = 127.0.0.1 ]; then say "  (listening on this machine only. From your laptop: ssh -L $DD_PORT:localhost:$DD_PORT -L $DT_UI_PORT:localhost:$DT_UI_PORT -L $DT_API_PORT:localhost:$DT_API_PORT user@this-server)"; fi
say
if [ ${#MANUAL[@]} -gt 0 ]; then
  say "${Y}${#MANUAL[@]} thing(s) need you:${N}"; for m in "${MANUAL[@]}"; do say "  - $m"; done; say
fi
say "Next steps: ${B}docs/POST_INSTALL.md${N} (30 minutes), then ${B}docs/USER_GUIDE.md${N}. Summary saved in $SUM."
say "Daily use: aspm help   (or ./aspmctl help from this folder)"
