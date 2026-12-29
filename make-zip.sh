#!/bin/sh
# Build dist/HelloBP2-<version>.zip — the folder a new user unzips and installs:
#
#   unzip HelloBP2-<version>.zip && cd HelloBP2 && ./install.sh
#
# Contains the skills, bpctl, the Claude Code plugin (commands + approval hook)
# and the docs. Leaves out tests, the test virtualenv, caches and anything
# account-specific.
set -eu
cd "$(dirname "$0")"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' skills/hellobp2/scripts/bpctl/cli.py)
OUT="dist/HelloBP2-$VERSION.zip"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p dist "$STAGE/HelloBP2"
for item in install.sh AGENTS.md README.md GETTING-STARTED.md CREDENTIALS.md DOUBAO.md MIGRATION-GUIDE.md \
            .claude-plugin commands hooks skills; do
    cp -R "$item" "$STAGE/HelloBP2/"
done
find "$STAGE" \( -name __pycache__ -o -name '*.pyc' -o -name .DS_Store -o -name .pytest_cache \
                 -o -name verified.json -o -name bpctl.json \) -prune -exec rm -rf {} +
rm -f "$OUT"
(cd "$STAGE" && zip -qr -X "$OLDPWD/$OUT" HelloBP2)
echo "$OUT ($(du -h "$OUT" | cut -f1 | tr -d ' '))"
