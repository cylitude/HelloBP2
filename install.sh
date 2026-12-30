#!/bin/sh
# HelloBP 2.0 installer — works with any coding agent.
#
# Installs two things:
#   1. `bpctl` on PATH — a plain CLI, usable by any agent that can run a shell.
#   2. Agent context — so the agent knows the CLI exists and how to use it.
#      Claude Code gets the hellobp2 plugin: both skills plus a hook that makes
#      every real change (--live) wait for your approval.
#
# bpctl and the agent context point back into this checkout. Claude Code keeps
# its own copy of the plugin per version, so after `git pull` re-run this
# script (and restart an MCP connector such as Doubao Work's).
# Re-running this script is safe and idempotent.
#
# Usage:
#   ./install.sh                       # auto-detect agents, user scope
#   ./install.sh --scope project       # install into ./ instead of $HOME
#   ./install.sh --agent claude,cursor # only these
#   ./install.sh --list                # show what would be detected
#   ./install.sh --dry-run             # print actions, change nothing
#   ./install.sh --uninstall           # remove what this script installed

set -eu

REPO="$(cd "$(dirname "$0")" && pwd)"
SKILLS="$REPO/skills"
BPCTL_SRC="$SKILLS/hellobp2/scripts/bpctl.py"
AGENTS_SRC="$REPO/AGENTS.md"

DRY_RUN=0
SCOPE=user
AGENTS_WANTED=auto
UNINSTALL=0
LIST_ONLY=0
BIN_DIR="${BPCTL_BIN_DIR:-$HOME/.local/bin}"

MARK_BEGIN="<!-- BEGIN HelloBP 2.0 -->"
MARK_END="<!-- END HelloBP 2.0 -->"

RED=''; GRN=''; YLW=''; DIM=''; RST=''
if [ -t 1 ] && [ "${NO_COLOR:-}" = "" ]; then
    RED=$(printf '\033[31m'); GRN=$(printf '\033[32m')
    YLW=$(printf '\033[33m'); DIM=$(printf '\033[2m'); RST=$(printf '\033[0m')
fi

say()  { printf '%s\n' "$*"; }
ok()   { [ "$DRY_RUN" = 1 ] && return 0; printf '  %s✓%s %s\n' "$GRN" "$RST" "$*"; }
skip() { printf '  %s·%s %s%s%s\n' "$DIM" "$RST" "$DIM" "$*" "$RST"; }
warn() { printf '  %s!%s %s\n' "$YLW" "$RST" "$*"; }
die()  { printf '%serror:%s %s\n' "$RED" "$RST" "$*" >&2; exit 1; }

run() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '  %swould:%s %s\n' "$DIM" "$RST" "$*"
    else
        "$@"
    fi
}

# Same, but keeps the command's own chatter off the screen.
runq() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '  %swould:%s %s\n' "$DIM" "$RST" "$*"
    else
        "$@" >/dev/null
    fi
}

# Print the leading comment block only — it stops at the first line that is not
# a comment, so the banner cannot drift out of sync with the code below it.
usage() {
    awk 'NR==1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "$0"
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --scope)     SCOPE="${2:?--scope needs user|project}"; shift 2 ;;
        --scope=*)   SCOPE="${1#*=}"; shift ;;
        --agent)     AGENTS_WANTED="${2:?--agent needs a list}"; shift 2 ;;
        --agent=*)   AGENTS_WANTED="${1#*=}"; shift ;;
        --dry-run)   DRY_RUN=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --list)      LIST_ONLY=1; shift ;;
        -h|--help)   usage ;;
        *)           die "unknown option: $1 (try --help)" ;;
    esac
done

case "$SCOPE" in
    user|project) ;;
    *) die "--scope must be 'user' or 'project', got '$SCOPE'" ;;
esac

# ---------------------------------------------------------------- preflight

preflight() {
    command -v python3 >/dev/null 2>&1 || die "python3 not found. HelloBP needs Python 3.9+."
    python3 - <<'PY' || die "Python 3.9+ required. Found: $(python3 --version 2>&1)"
import sys
sys.exit(0 if sys.version_info >= (3, 9) else 1)
PY
    [ -f "$BPCTL_SRC" ] || die "bpctl not found at $BPCTL_SRC — is this checkout complete?"
}

# ------------------------------------------------------- agent target table
#
# Each agent maps to a destination that its own convention already reads.
# "skill" targets get a directory symlink; "doc" targets get a marked block
# appended to a markdown file we do not otherwise own; "none" means the agent
# has no user-level instructions file (its user rules live in its settings), so
# the user is pointed at --scope project instead.
#
# Checked against each agent's docs (2026-12): Codex reads ~/.codex/AGENTS.md and
# a project's AGENTS.md; Gemini CLI ~/.gemini/GEMINI.md and a project's
# GEMINI.md; Cline ~/Documents/Cline/Rules/ and a project's .clinerules/;
# Copilot, Windsurf and Cline read a project's AGENTS.md too.

target_for() {
    _agent="$1"; _kind=""; _path=""
    if [ "$SCOPE" = user ]; then
        case "$_agent" in
            claude)   _kind=plugin; _path="$HOME/.claude/skills" ;;
            agents)   _kind=doc;  _path="$HOME/AGENTS.md" ;;
            codex)    _kind=doc;  _path="$HOME/.codex/AGENTS.md" ;;
            gemini)   _kind=doc;  _path="$HOME/.gemini/GEMINI.md" ;;
            cline)    _kind=doc;  _path="$HOME/Documents/Cline/Rules/hellobp2.md" ;;
            cursor|windsurf|copilot)
                      _kind=none; _path="(no user-level file — run with --scope project in the working folder)" ;;
            *) return 1 ;;
        esac
    else
        case "$_agent" in
            claude)   _kind=plugin; _path="$PWD/.claude/skills" ;;
            agents|codex) _kind=doc; _path="$PWD/AGENTS.md" ;;
            gemini)   _kind=doc;  _path="$PWD/GEMINI.md" ;;
            cursor)   _kind=doc;  _path="$PWD/.cursor/rules/hellobp2.md" ;;
            windsurf) _kind=doc;  _path="$PWD/.windsurf/rules/hellobp2.md" ;;
            copilot)  _kind=doc;  _path="$PWD/.github/copilot-instructions.md" ;;
            cline)    _kind=doc;  _path="$PWD/.clinerules/hellobp2.md" ;;
            *) return 1 ;;
        esac
    fi
    printf '%s\t%s\n' "$_kind" "$_path"
}

# Files older versions of this installer wrote where no agent reads them.
legacy_paths() {
    printf '%s\n' "$HOME/.cursor/rules/hellobp2.md" "$HOME/.windsurf/rules/hellobp2.md" \
        "$HOME/.github/copilot-instructions.md" "$HOME/.clinerules/hellobp2.md" \
        "$HOME/GEMINI.md" "$PWD/.codex/AGENTS.md"
}

# Remove HelloBP's marked block from a file, and the file if nothing else is left.
strip_block() {
    _f="$1"
    [ -f "$_f" ] || return 0
    [ "$_f" = "$AGENTS_SRC" ] && return 0
    grep -qF "$MARK_BEGIN" "$_f" 2>/dev/null || return 0
    if [ "$DRY_RUN" = 1 ]; then
        printf '  %swould:%s strip HelloBP block from %s\n' "$DIM" "$RST" "$_f"
        return 0
    fi
    _tmp="$_f.hellobp.tmp"
    sed "/$MARK_BEGIN/,/$MARK_END/d" "$_f" > "$_tmp" && mv "$_tmp" "$_f"
    # Remove the file entirely if the block (and blank lines) was all it held.
    grep -q '[^[:space:]]' "$_f" 2>/dev/null || rm -f "$_f"
    ok "removed old HelloBP block from $_f"
}

# An agent is "present" if its config root already exists — evidence the user
# actually uses it. AGENTS.md is the portable default and is always installed.
detected() {
    _found=""
    if [ "$SCOPE" = user ]; then _base="$HOME"; else _base="$PWD"; fi
    { [ -d "$HOME/.claude" ] || command -v claude >/dev/null 2>&1; } && _found="$_found claude"
    [ -d "$_base/.cursor" ]     && _found="$_found cursor"
    [ -d "$_base/.windsurf" ]   && _found="$_found windsurf"
    [ -d "$_base/.github" ]     && _found="$_found copilot"
    if [ "$SCOPE" = user ]; then
        [ -d "$HOME/Documents/Cline" ] && _found="$_found cline"
    else
        [ -d "$_base/.clinerules" ] && _found="$_found cline"
    fi
    [ -d "$_base/.codex" ] || [ -d "$HOME/.codex" ] && _found="$_found codex"
    [ -f "$_base/GEMINI.md" ] || [ -d "$HOME/.gemini" ] && _found="$_found gemini"
    printf '%s agents\n' "$_found"
}

resolve_agents() {
    if [ "$AGENTS_WANTED" = auto ]; then
        detected
    elif [ "$AGENTS_WANTED" = all ]; then
        echo "claude agents gemini cursor windsurf copilot cline codex"
    else
        printf '%s\n' "$AGENTS_WANTED" | tr ',' ' '
    fi
}

# ------------------------------------------------------------------ install

install_bin() {
    say ""
    say "bpctl on PATH"
    if [ "$DRY_RUN" != 1 ]; then mkdir -p "$BIN_DIR"; fi
    run ln -sfn "$BPCTL_SRC" "$BIN_DIR/bpctl"
    if [ "$DRY_RUN" != 1 ]; then chmod +x "$BPCTL_SRC" 2>/dev/null || true; fi
    ok "$BIN_DIR/bpctl"

    case ":${PATH}:" in
        *":$BIN_DIR:"*) ;;
        *) warn "$BIN_DIR is not on your PATH. Add it:"
           say  "        echo 'export PATH=\"\$PATH:$BIN_DIR\"' >> ~/.zshrc && exec zsh" ;;
    esac
}

install_skill() {
    _dir="$1"
    if [ "$DRY_RUN" != 1 ]; then mkdir -p "$_dir"; fi
    for _s in hellobp2 hellobp2-migrate; do
        run ln -sfn "$SKILLS/$_s" "$_dir/$_s"
        ok "$_dir/$_s"
    done
}

# Claude Code: install the plugin from this checkout. Skill links from older
# installs are removed, or Claude Code would list every skill twice — and the
# linked copies would come without the approval hook.
install_plugin() {
    _dir="$1"
    if ! command -v claude >/dev/null 2>&1; then
        warn "claude CLI not found — linking the skills instead."
        warn "Without the plugin there is no approval hook: --live changes will not ask first."
        install_skill "$_dir"
        return 0
    fi
    if [ "$SCOPE" = user ]; then _cs=user; else _cs=project; fi
    if claude plugin marketplace list 2>/dev/null | grep -q "hellobp-marketplace"; then
        runq claude plugin marketplace update hellobp-marketplace
        ok "marketplace hellobp-marketplace (refreshed)"
    else
        runq claude plugin marketplace add "$REPO" --scope "$_cs"
        ok "marketplace hellobp-marketplace → $REPO"
    fi
    if claude plugin list 2>/dev/null | grep -q "hellobp2@hellobp-marketplace"; then
        runq claude plugin update hellobp2@hellobp-marketplace --scope "$_cs"
        # `update` keeps the cached copy while the version is unchanged. If the
        # installed copy isn't from this checkout's commit, install it afresh.
        _head=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || true)
        _have=$(python3 - "$HOME/.claude/plugins/installed_plugins.json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
for rec in (data.get("plugins") or {}).get("hellobp2@hellobp-marketplace") or []:
    print(rec.get("gitCommitSha") or "")
    break
PYEOF
)
        if [ -n "$_head" ] && [ "$_have" != "$_head" ]; then
            runq claude plugin uninstall hellobp2@hellobp-marketplace --scope "$_cs"
            runq claude plugin install hellobp2@hellobp-marketplace --scope "$_cs"
            ok "plugin hellobp2 (reinstalled from ${_head%"${_head#???????}"}: the cached copy was older)"
        else
            ok "plugin hellobp2 (up to date)"
        fi
    else
        runq claude plugin install hellobp2@hellobp-marketplace --scope "$_cs"
        ok "plugin hellobp2 — skills hellobp2, hellobp2-migrate + approval hook"
    fi
    for _s in hellobp2 hellobp2-migrate; do
        _p="$_dir/$_s"
        if [ -L "$_p" ] && [ "$(readlink "$_p")" = "$SKILLS/$_s" ]; then
            run rm -f "$_p"
            ok "removed old skill link $_p"
        fi
    done
}

# Append a delimited block referencing AGENTS.md, rather than duplicating its
# body into half a dozen files that then drift apart.
install_doc() {
    _file="$1"
    _dir="$(dirname "$_file")"

    # A bare AGENTS.md at repo root in project scope IS the source — don't
    # make it point at itself.
    if [ "$_file" = "$AGENTS_SRC" ]; then
        skip "$_file (this is the source file)"
        return 0
    fi

    if [ -f "$_file" ] && grep -qF "$MARK_BEGIN" "$_file" 2>/dev/null; then
        if grep -qF "$AGENTS_SRC" "$_file" 2>/dev/null; then
            skip "$_file (already installed)"
            return 0
        fi
        # A block exists but was written from a different checkout, so it points
        # at a path that may no longer exist. Checking only for the marker would
        # leave it stale forever — strip it and write a fresh one below.
        if [ "$DRY_RUN" = 1 ]; then
            printf '  %swould:%s repoint HelloBP block in %s\n' "$DIM" "$RST" "$_file"
            return 0
        fi
        _tmp="$_file.hellobp.tmp"
        sed "/$MARK_BEGIN/,/$MARK_END/d" "$_file" > "$_tmp" && mv "$_tmp" "$_file"
    fi

    if [ "$DRY_RUN" = 1 ]; then
        printf '  %swould:%s append HelloBP block to %s\n' "$DIM" "$RST" "$_file"
        return 0
    fi

    mkdir -p "$_dir"
    [ -f "$_file" ] && printf '\n' >> "$_file"
    cat >> "$_file" <<EOF
$MARK_BEGIN
## HelloBP 2.0 — BytePlus CDN, WAF, DNS & certificates

This machine has \`bpctl\`, a signed CLI that reaches every BytePlus CDN, WAF,
DNS and Certificate API action. **Never hand-roll a BytePlus signature** — the
signing is subtle and \`bpctl\` is verified against the official SDK.

    bpctl whoami                      # masked account + mode
    bpctl probe --save                # verify signing (read-only, run once)
    bpctl call cdn ListCdnDomains     # any action, any service

Reads run live. **Writes are simulated unless \`--live\` is passed.** Confirm
with the user before the first \`--live\` call and say what will change.

Full instructions, gotchas and the Cloudflare migration map:
$AGENTS_SRC
$MARK_END
EOF
    ok "$_file"
}

# ---------------------------------------------------------------- uninstall

do_uninstall() {
    say ""
    say "Removing HelloBP 2.0"
    run rm -f "$BIN_DIR/bpctl" && ok "$BIN_DIR/bpctl"

    if command -v claude >/dev/null 2>&1 &&
       claude plugin list 2>/dev/null | grep -q "hellobp2@hellobp-marketplace"; then
        runq claude plugin uninstall hellobp2@hellobp-marketplace && ok "plugin hellobp2"
        runq claude plugin marketplace remove hellobp-marketplace && ok "marketplace hellobp-marketplace"
    fi

    for _scope_base in "$HOME" "$PWD"; do
        for _s in hellobp2 hellobp2-migrate; do
            _p="$_scope_base/.claude/skills/$_s"
            if [ -L "$_p" ]; then run rm -f "$_p"; ok "$_p"; fi
        done
    done

    for _agent in agents gemini cursor windsurf copilot cline codex; do
        _t="$(target_for "$_agent")" || continue
        [ "$(printf '%s' "$_t" | cut -f1)" = doc ] || continue
        strip_block "$(printf '%s' "$_t" | cut -f2)"
    done
    legacy_paths | while IFS= read -r _p; do strip_block "$_p"; done

    say ""
    say "Done. The checkout at $REPO was not touched."
    exit 0
}

# --------------------------------------------------------------------- main

preflight

if [ "$LIST_ONLY" = 1 ]; then
    say "Scope: $SCOPE"
    say "Detected agents:$(detected)"
    say ""
    for _agent in $(resolve_agents); do
        _t="$(target_for "$_agent")" || { warn "unknown agent: $_agent"; continue; }
        printf '  %-10s %s\n' "$_agent" "$(printf '%s' "$_t" | cut -f2)"
    done
    exit 0
fi

[ "$UNINSTALL" = 1 ] && do_uninstall

say ""
say "HelloBP 2.0 — installing ($SCOPE scope)"
[ "$DRY_RUN" = 1 ] && say "${DIM}dry run — nothing will change${RST}"

install_bin

say ""
say "Agent context"
_any=0
for _agent in $(resolve_agents); do
    _t="$(target_for "$_agent")" || { warn "unknown agent: $_agent"; continue; }
    _kind="$(printf '%s' "$_t" | cut -f1)"
    _path="$(printf '%s' "$_t" | cut -f2)"
    _any=1
    case "$_kind" in
        plugin) install_plugin "$_path" ;;
        skill)  install_skill  "$_path" ;;
        doc)    install_doc    "$_path" ;;
        none)   skip "$_agent: $_path" ;;
    esac
done
if [ "$SCOPE" = user ]; then
    legacy_paths | while IFS= read -r _p; do strip_block "$_p"; done
fi
[ "$_any" = 0 ] && warn "no agents selected — try --agent all"

say ""
say "Next — three steps:"
say "  1. ${DIM}bpctl setup <account>${RST}        in this terminal: your BytePlus keys and"
say "                                  Cloudflare token, typed hidden, then checked"
say "  2. ${DIM}/hellobp2:assess <zone> <account>${RST}   in Claude Code: what would migrate (creates nothing)"
say "  3. ${DIM}/hellobp2:migrate <zone> <account>${RST}  the whole migration, one approval, then report.html"
say ""
say "Doubao Work and other MCP apps: ${DIM}bpctl setup --connector <account>${RST} prints the"
say "  connector's fields to copy, and ready-made prompts (see DOUBAO.md)."
say "Other agents: \"Use HelloBP to migrate <zone> to BytePlus with account <account>.\""
say "Check: ${DIM}bpctl --version${RST} → bpctl 2.5.9"
say ""
