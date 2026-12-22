#!/usr/bin/env bash
# Create the local environment: minikube + Argo CD + extension + demo application.
source "$(dirname "$0")/common.sh"

if ! minikube -p "$PROFILE" status >/dev/null 2>&1; then
  log "Starting minikube profile '$PROFILE' (current kubectl context is left unchanged)"
  minikube start -p "$PROFILE" --driver=docker --cpus=2 --memory=3000 --keep-context
fi

# The UI ConfigMap must exist before argocd-server starts (its init container reads it).
bash "$ROOT/hack/ui.sh"

log "Installing Argo CD"
h upgrade --install argocd argo-cd --repo https://argoproj.github.io/argo-helm \
  $(version_flag "$ARGOCD_CHART_VERSION") \
  -n "$NS" --create-namespace -f "$ROOT/deploy/local/argocd-values.yaml" --wait --timeout 10m

log "Applying the demo application"
k apply -f "$ROOT/deploy/local/demo/application.yaml"

log "Done"
echo "Admin password: $(k -n "$NS" get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d)"
echo "Open the UI:    bash hack/port-forward.sh   ->  http://localhost:8082/applications (user: admin)"
