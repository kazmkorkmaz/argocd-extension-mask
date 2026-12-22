#!/usr/bin/env bash
# Build the UI bundle and reload it into argocd-server.
source "$(dirname "$0")/common.sh"

log "Building UI bundle"
(cd "$ROOT/ui" && { [ -d node_modules ] || npm ci --no-fund --no-audit; } && npm run build)

log "Updating ConfigMap mask-argocd-extension-ui"
k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$NS" create configmap mask-argocd-extension-ui \
  --from-file=extension-mask.js="$ROOT/ui/dist/resources/mask/extension-mask.js" \
  --dry-run=client -o yaml | k apply -f -

if k -n "$NS" get deploy argocd-server >/dev/null 2>&1; then
  log "Restarting argocd-server so its init container copies the new bundle"
  k -n "$NS" rollout restart deploy/argocd-server
  k -n "$NS" rollout status deploy/argocd-server --timeout=180s
  echo "Reload the Argo CD page in your browser (hard refresh)."
fi
