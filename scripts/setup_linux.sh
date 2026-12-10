#!/usr/bin/env bash
# ReconMatrix Recon — reproducible Linux setup (Debian/Ubuntu family tested).
#
# Safe to rerun. It only:
#   * creates or reuses ./.venv (never deletes it),
#   * installs this project into that venv (editable, with the dev/test extras),
#   * reports which optional recon binaries are on $PATH,
#   * validates the install (CLI starts, plugins register; --with-tests also runs pytest).
# It never uses sudo, never installs packages globally, never touches ~/.reconmatrix or any
# scan workspace, and never runs a scan.
#
# Usage: scripts/setup_linux.sh [--with-tests] [--with-pdf]

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${PROJECT_ROOT}/.venv"
MIN_PY_MAJOR=3
MIN_PY_MINOR=12
RUN_TESTS=0
EXTRAS="dev"

for arg in "$@"; do
    case "$arg" in
        --with-tests) RUN_TESTS=1 ;;
        --with-pdf) EXTRAS="dev,pdf" ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [[ -t 1 ]]; then
    GREEN=$'\e[32m'; RED=$'\e[31m'; YELLOW=$'\e[33m'; BOLD=$'\e[1m'; RESET=$'\e[0m'
else
    GREEN=""; RED=""; YELLOW=""; BOLD=""; RESET=""
fi
ok()   { echo "${GREEN}[ OK ]${RESET} $*"; }
warn() { echo "${YELLOW}[WARN]${RESET} $*"; }
fail() { echo "${RED}[FAIL]${RESET} $*" >&2; exit 1; }
step() { echo; echo "${BOLD}==> $*${RESET}"; }

cd "$PROJECT_ROOT"

# --- 1. Python ------------------------------------------------------------------------
step "Checking Python (>= ${MIN_PY_MAJOR}.${MIN_PY_MINOR})"
PYTHON=""
for candidate in python3.13 python3.12 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c \
        "import sys; sys.exit(0 if sys.version_info >= (${MIN_PY_MAJOR}, ${MIN_PY_MINOR}) else 1)"; then
        PYTHON="$(command -v "$candidate")"
        break
    fi
done
[[ -n "$PYTHON" ]] || fail "Python ${MIN_PY_MAJOR}.${MIN_PY_MINOR}+ not found. Install it: sudo apt install python3.12 python3.12-venv"
ok "Using $PYTHON ($("$PYTHON" --version 2>&1))"

if ! "$PYTHON" -c "import venv, ensurepip" >/dev/null 2>&1; then
    PY_MM="$("$PYTHON" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
    fail "Python venv/ensurepip support missing. Install it: sudo apt install python${PY_MM}-venv"
fi

# --- 2. Virtual environment -----------------------------------------------------------
step "Preparing virtual environment at ${VENV_DIR}"
if [[ -x "${VENV_DIR}/bin/python" ]]; then
    if "${VENV_DIR}/bin/python" -c \
        "import sys; sys.exit(0 if sys.version_info >= (${MIN_PY_MAJOR}, ${MIN_PY_MINOR}) else 1)"; then
        ok "Reusing existing .venv ($("${VENV_DIR}/bin/python" --version 2>&1))"
    else
        fail ".venv exists but uses Python < ${MIN_PY_MAJOR}.${MIN_PY_MINOR}. Move it aside (mv .venv .venv.old) and rerun."
    fi
elif [[ -e "${VENV_DIR}" ]]; then
    # A venv copied from another machine has interpreter symlinks that point nowhere.
    fail ".venv exists but is broken (copied from another system?). Move it aside (mv .venv .venv.old) and rerun."
else
    "$PYTHON" -m venv "$VENV_DIR"
    ok "Created .venv"
fi
VPY="${VENV_DIR}/bin/python"

# --- 3. Python dependencies -----------------------------------------------------------
step "Installing ReconMatrix and Python dependencies (extras: ${EXTRAS})"
"$VPY" -m pip install --quiet --upgrade pip setuptools wheel
"$VPY" -m pip install --quiet -e ".[${EXTRAS}]"
if "$VPY" -m pip check >/dev/null; then
    ok "Dependencies installed and consistent (pip check)"
else
    warn "pip check reported dependency conflicts — run: ${VPY} -m pip check"
fi

# --- 4. External recon tools (all optional) -------------------------------------------
step "Checking optional external tools"
GO_BIN=""
if command -v go >/dev/null 2>&1; then
    GO_BIN="$(go env GOPATH 2>/dev/null)/bin"
    ok "Go found: $(go version)"
    case ":${PATH}:" in
        *":${GO_BIN}:"*) ok "${GO_BIN} is on PATH" ;;
        *) warn "${GO_BIN} is NOT on PATH — Go-installed tools (subfinder, httpx, ...) won't be found." \
                "Add to ~/.bashrc:  export PATH=\"\$PATH:${GO_BIN}\"" ;;
    esac
else
    warn "Go not found — needed only to install the ProjectDiscovery/tomnomnom tools (see INSTALL.md)."
fi

# Binaries the registered plugins invoke. A missing one only skips that plugin.
TOOLS=(subfinder assetfinder findomain amass dig dnsx httpx naabu nmap whatweb webanalyze
       wafw00f gau waybackurls waymore katana feroxbuster gowitness tesseract whois)
missing=()
for tool in "${TOOLS[@]}"; do
    if path="$(command -v "$tool" 2>/dev/null)"; then
        printf '  %s%-12s%s %s\n' "$GREEN" "$tool" "$RESET" "$path"
    else
        printf '  %s%-12s%s missing\n' "$YELLOW" "$tool" "$RESET"
        missing+=("$tool")
    fi
done
if ((${#missing[@]})); then
    warn "${#missing[@]} optional tool(s) missing: ${missing[*]}"
    warn "Their plugins are skipped at scan time. Install hints: ${VENV_DIR}/bin/reconmatrix doctor --fix"
fi

# ProjectDiscovery httpx and the Python 'httpx' package share a name; make sure the one
# that resolves first is the Go tool the httpx plugins expect.
if command -v httpx >/dev/null 2>&1 && ! httpx -version 2>&1 | grep -qi "current version"; then
    warn "'httpx' on PATH ($(command -v httpx)) is not ProjectDiscovery httpx — the httpx plugins will fail."
fi

# --- 5. Validation --------------------------------------------------------------------
step "Validating installation"
"${VENV_DIR}/bin/reconmatrix" --version >/dev/null || fail "'reconmatrix --version' failed"
ok "CLI starts: $("${VENV_DIR}/bin/reconmatrix" --version)"
"$VPY" -m reconmatrix --help >/dev/null || fail "'python -m reconmatrix' failed"
ok "python -m reconmatrix works"
PLUGIN_COUNT="$("$VPY" -c 'from reconmatrix.bootstrap import build_default_registry as b; print(len(list(b().all_plugins())))')" \
    || fail "Plugin registry failed to build"
ok "${PLUGIN_COUNT} plugins registered"

if ((RUN_TESTS)); then
    step "Running test suite"
    "$VPY" -m pytest -q || fail "Test suite failed"
    ok "Test suite passed"
fi

step "Done"
echo "Activate the environment:  source .venv/bin/activate"
echo "Check tools & API keys:    reconmatrix doctor"
echo "Start a scan (authorized targets only):  reconmatrix scan <domain>"
