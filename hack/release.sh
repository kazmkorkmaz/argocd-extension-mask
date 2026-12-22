#!/usr/bin/env bash
# Build the release artifacts: UI bundle + checksums.
#   bash hack/release.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

(cd "$ROOT/ui" && npm ci --no-fund --no-audit && npm run typecheck && npm test && npm run package)
# "<sha256>  <file>": argocd-extension-installer matches the name exactly
# (no "*" binary marker, which sha256sum adds on Windows).
(cd "$ROOT/ui/dist" && printf '%s  %s\n' "$(sha256sum < extension-mask.tar | cut -d' ' -f1)" extension-mask.tar > checksums.txt && cat checksums.txt)
echo "Artifacts: ui/dist/extension-mask.tar ui/dist/checksums.txt"
