#!/usr/bin/env bash
# Set the single project version across every reactor pom.
# Usage: scripts/set-version.sh 0.2.0
set -euo pipefail
new="${1:?usage: set-version.sh <version>}"
cd "$(dirname "$0")/.."
old=$(sed -n 's:.*<tokido.version>\(.*\)</tokido.version>.*:\1:p' pom.xml)
test -n "$old"
git ls-files '*pom.xml' | grep -v '^parked/' | while read -r pom; do
  sed -i.bak "s:<version>${old}</version>:<version>${new}</version>:; s:<tokido.version>${old}</tokido.version>:<tokido.version>${new}</tokido.version>:" "$pom"
  rm -f "$pom.bak"
done
# Only our own versions may change; a plugin that happens to have the same version keeps it as a property.
echo "$old -> $new"
