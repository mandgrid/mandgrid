#!/bin/sh
# Mandgrid installer — one command, no account, no sudo.
#
#   curl -fsSL https://mandgrid.orbitalwake.ai/install | sh
#   mandgrid demo
#
# What it does:
#   1. Detects OS/arch and a Python >= 3.10.
#   2. Checks isolation prerequisites (bubblewrap/socat on Linux,
#      sandbox-exec on macOS) and prints the exact install command
#      for your package manager if something is missing. It never
#      runs sudo and never installs system packages for you.
#   3. Installs Mandgrid with pipx if present, else uv, else a
#      private venv under ~/.local/share/mandgrid with a symlink in
#      ~/.local/bin. Mandgrid itself has zero Python dependencies.
#   4. Verifies `mandgrid --version` and prints the next two commands.
#
# Environment overrides:
#   MANDGRID_VERSION=x.y.z        pin a PyPI version
#   MANDGRID_WHEEL=/path/to.whl   install a local wheel instead of PyPI
#                                 (pre-release / offline proof)
#   MANDGRID_PYTHON=/path/python  interpreter to use
#   MANDGRID_INSTALL_METHOD=auto|pipx|uv|venv
#   MANDGRID_HOME=DIR             venv home (default ~/.local/share/mandgrid)
#   MANDGRID_BIN_DIR=DIR          symlink dir (default ~/.local/bin)
#   MANDGRID_DRY_RUN=1            print the plan, install nothing
#
# Flags: --help, --dry-run, --version x.y.z
#   curl -fsSL .../install | sh -s -- --dry-run

set -eu

VERSION="${MANDGRID_VERSION:-}"
WHEEL="${MANDGRID_WHEEL:-}"
METHOD="${MANDGRID_INSTALL_METHOD:-auto}"
DRY_RUN="${MANDGRID_DRY_RUN:-0}"
MANDGRID_HOME="${MANDGRID_HOME:-$HOME/.local/share/mandgrid}"
BIN_DIR="${MANDGRID_BIN_DIR:-$HOME/.local/bin}"
ISSUES_URL="https://github.com/mandgrid/mandgrid/issues"

usage() {
    cat <<'EOF'
Mandgrid installer

  curl -fsSL https://mandgrid.orbitalwake.ai/install | sh
  mandgrid demo

Flags:
  --help            this text
  --dry-run         print the plan (OS, Python, deps, method), install nothing
  --version x.y.z   pin a PyPI version

Environment:
  MANDGRID_WHEEL=/path/to/mandgrid-x.y.z-py3-none-any.whl
                    install a local wheel instead of PyPI
  MANDGRID_INSTALL_METHOD=auto|pipx|uv|venv   (default: auto)
  MANDGRID_PYTHON=/path/to/python3             (default: first >= 3.10 found)
  MANDGRID_BIN_DIR=DIR                         (default: ~/.local/bin)

No sudo, no account. System prerequisites (bubblewrap/socat) are
checked and explained, never installed for you.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --dry-run) DRY_RUN=1 ;;
        --version)
            [ $# -ge 2 ] || { echo "error: --version needs a value (e.g. --version 0.2.0)" >&2; exit 2; }
            VERSION="$2"; shift ;;
        *) echo "error: unknown flag '$1' (try --help)" >&2; exit 2 ;;
    esac
    shift
done

say()  { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

# --- OS / arch -------------------------------------------------------------
OS="$(uname -s 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$OS" in
    Linux|Darwin) ;;
    MINGW*|MSYS*|CYGWIN*)
        die "native Windows install is not supported yet (the Windows isolation backend is generation-only and unverified on hardware).
       Next step: run this installer inside WSL2 (a Linux distribution), where bubblewrap isolation works today." ;;
    *)
        die "unsupported OS '$OS'. Mandgrid runs on Linux (bubblewrap/Landlock) and macOS (seatbelt).
       Next step: use a Linux/macOS machine or WSL2, or join the hosted waitlist at https://mandgrid.orbitalwake.ai/" ;;
esac
case "$ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *) warn "unusual architecture '$ARCH'; Mandgrid is pure Python (no compiled wheels), so this should still work." ;;
esac

# --- Python >= 3.10 ----------------------------------------------------------
find_python() {
    if [ -n "${MANDGRID_PYTHON:-}" ]; then
        printf '%s\n' "$MANDGRID_PYTHON"; return
    fi
    for cand in python3.13 python3.12 python3.11 python3.10 python3; do
        if command -v "$cand" >/dev/null 2>&1; then
            # Full path: pipx --python wants a path, not a name.
            command -v "$cand"; return
        fi
    done
}
PYTHON="$(find_python || true)"
[ -n "$PYTHON" ] || die "no Python found on PATH. Mandgrid needs Python >= 3.10 (stdlib only, no dependencies).
       Next step: install Python 3.12+ from https://www.python.org/downloads/ or your package manager, then re-run this installer."
command -v "$PYTHON" >/dev/null 2>&1 || [ -x "$PYTHON" ] || \
    die "MANDGRID_PYTHON='$PYTHON' is not executable. Point it at a Python >= 3.10 interpreter, or unset it."
PY_VERSION="$("$PYTHON" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || echo unknown)"
if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    die "Python $PY_VERSION is too old; Mandgrid needs >= 3.10.
       Next step: install Python 3.12+ (https://www.python.org/downloads/) and re-run, or set MANDGRID_PYTHON=/path/to/newer/python3."
fi

# --- Isolation prerequisites (check + explain, never sudo) ------------------
pkg_hint() {
    # $1 = package name; prints the install command for this machine.
    if command -v apt-get >/dev/null 2>&1; then echo "sudo apt-get install -y $1"
    elif command -v dnf >/dev/null 2>&1; then echo "sudo dnf install -y $1"
    elif command -v pacman >/dev/null 2>&1; then echo "sudo pacman -S --noconfirm $1"
    elif command -v zypper >/dev/null 2>&1; then echo "sudo zypper install -y $1"
    elif command -v apk >/dev/null 2>&1; then echo "sudo apk add $1"
    elif command -v brew >/dev/null 2>&1; then echo "brew install $1"
    else echo "install '$1' with your OS package manager"
    fi
}

DEP_NOTES=""
if [ "$OS" = "Linux" ]; then
    if command -v bwrap >/dev/null 2>&1; then
        DEP_NOTES="bubblewrap: found (strongest local isolation)"
    else
        DEP_NOTES="bubblewrap: MISSING — without it Mandgrid falls back to Landlock if your kernel supports it, else plain mode (NOT isolation).
       Fix: $(pkg_hint bubblewrap)"
    fi
    if command -v socat >/dev/null 2>&1; then
        DEP_NOTES="$DEP_NOTES
socat: found (fast egress relay)"
    else
        DEP_NOTES="$DEP_NOTES
socat: not found (optional; a Python forwarder is used instead, ~30ms slower per shell call).
       Optional fix: $(pkg_hint socat)"
    fi
else
    if [ -x /usr/bin/sandbox-exec ]; then
        DEP_NOTES="sandbox-exec: found (macOS seatbelt backend; implemented, hardware verification in progress — see README honest limits)"
    else
        DEP_NOTES="sandbox-exec: MISSING at /usr/bin/sandbox-exec. Mandgrid fails closed on macOS rather than degrading to plain mode.
       Fix: use a stock macOS install (sandbox-exec ships with macOS), or run Mandgrid in a Linux VM/WSL2-equivalent."
    fi
fi

# --- Install spec + method ---------------------------------------------------
if [ -n "$WHEEL" ]; then
    [ -f "$WHEEL" ] || die "MANDGRID_WHEEL='$WHEEL' does not exist. Build one first (see docs/RELEASING.md) or unset it to install from PyPI."
    SPEC="$WHEEL"
elif [ -n "$VERSION" ]; then
    SPEC="mandgrid==$VERSION"
else
    SPEC="mandgrid"
fi

case "$METHOD" in
    auto)
        if command -v pipx >/dev/null 2>&1; then METHOD=pipx
        elif command -v uv >/dev/null 2>&1; then METHOD=uv
        else METHOD=venv; fi ;;
    pipx|uv|venv) ;;
    *) die "MANDGRID_INSTALL_METHOD='$METHOD' is not one of auto|pipx|uv|venv." ;;
esac
if [ "$METHOD" = "pipx" ] && ! command -v pipx >/dev/null 2>&1; then
    die "MANDGRID_INSTALL_METHOD=pipx but pipx is not on PATH. Install pipx (https://pipx.pypa.io) or use MANDGRID_INSTALL_METHOD=venv."
fi
if [ "$METHOD" = "uv" ] && ! command -v uv >/dev/null 2>&1; then
    die "MANDGRID_INSTALL_METHOD=uv but uv is not on PATH. Install uv (https://docs.astral.sh/uv/) or use MANDGRID_INSTALL_METHOD=venv."
fi
if [ "$METHOD" = "venv" ] && ! "$PYTHON" -c 'import venv' 2>/dev/null; then
    die "Python's venv module is unavailable, so the venv install method cannot work.
       Fix: $(pkg_hint python3-venv)  (Debian/Ubuntu), or install pipx/uv and re-run."
fi

say "Mandgrid installer"
say "  OS/arch:  $OS/$ARCH"
say "  Python:   $PY_VERSION ($PYTHON)"
say "  $DEP_NOTES"
say "  Install:  $SPEC via $METHOD"
if [ "$METHOD" = "venv" ]; then
    say "  Venv:     $MANDGRID_HOME/venv  ->  $BIN_DIR/mandgrid"
fi

if [ "$DRY_RUN" = "1" ]; then
    say ""
    say "Dry run: nothing installed. Re-run without --dry-run to install,"
    say "then:  mandgrid demo"
    exit 0
fi

install_failed() {
    cat >&2 <<EOF
error: install failed (method: $METHOD, spec: $SPEC).

Next steps, in order:
  1. Check network access to PyPI (https://pypi.org/project/mandgrid/).
     If Mandgrid is not published yet, this is expected — install a
     local wheel instead:  MANDGRID_WHEEL=/path/to/mandgrid-*.whl sh install.sh
  2. Retry with the self-contained method:
       MANDGRID_INSTALL_METHOD=venv sh install.sh
  3. Confirm Python >= 3.10:  $PYTHON --version
  4. Still stuck? Report it with the output above: $ISSUES_URL
EOF
    exit 1
}

case "$METHOD" in
    pipx)
        pipx install --force --python "$PYTHON" "$SPEC" || install_failed
        ;;
    uv)
        uv tool install --force --python "$PYTHON" "$SPEC" || install_failed
        ;;
    venv)
        mkdir -p "$MANDGRID_HOME" "$BIN_DIR"
        if [ ! -x "$MANDGRID_HOME/venv/bin/python" ]; then
            "$PYTHON" -m venv "$MANDGRID_HOME/venv" || install_failed
        fi
        # No pip self-upgrade: Mandgrid has zero dependencies, and
        # skipping it keeps local-wheel installs fully offline.
        "$MANDGRID_HOME/venv/bin/python" -m pip install --upgrade "$SPEC" \
            || install_failed
        ln -sf "$MANDGRID_HOME/venv/bin/mandgrid" "$BIN_DIR/mandgrid"
        ;;
esac

# --- Verify + next steps ------------------------------------------------------
MANDGRID_BIN=""
if [ "$METHOD" = "venv" ] && [ -x "$BIN_DIR/mandgrid" ]; then
    MANDGRID_BIN="$BIN_DIR/mandgrid"
elif command -v mandgrid >/dev/null 2>&1; then
    MANDGRID_BIN="$(command -v mandgrid)"
elif [ -x "$HOME/.local/bin/mandgrid" ]; then
    MANDGRID_BIN="$HOME/.local/bin/mandgrid"
fi
[ -n "$MANDGRID_BIN" ] || die "install reported success but no 'mandgrid' executable was found on PATH or in ~/.local/bin.
       Next step: check 'pipx list' / 'uv tool list', or re-run with MANDGRID_INSTALL_METHOD=venv. Report: $ISSUES_URL"

INSTALLED_VERSION="$("$MANDGRID_BIN" --version 2>/dev/null || echo unknown)"
say ""
say "Installed: $INSTALLED_VERSION  ($MANDGRID_BIN)"

case ":$PATH:" in
    *":$(dirname "$MANDGRID_BIN"):"*) ;;
    *)
        warn "$(dirname "$MANDGRID_BIN") is not on your PATH. Add it:"
        say "       export PATH=\"$(dirname "$MANDGRID_BIN"):\$PATH\""
        say "       (add that line to ~/.bashrc or ~/.zshrc to keep it)"
        ;;
esac

say ""
say "Next (2 commands, no account):"
say "  mandgrid demo            # an agent tries to escape its mandate — and can't"
say "  mandgrid run -- claude   # wrap your own agent; mandate inferred, shown once"
