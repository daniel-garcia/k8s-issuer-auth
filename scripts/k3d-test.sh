#!/usr/bin/env bash
#
# End-to-end test using two k3d clusters:
#   - "central"  — runs the auth server
#   - "remote-1" — runs the client with a projected SA token
#
# The remote cluster's API server serves as its own OIDC issuer.
# The central server validates tokens by fetching JWKS from the remote API server.
#
# Prerequisites: k3d, kubectl, helm, docker
set -euo pipefail

IMAGE="${IMAGE:-ghcr.io/daniel-garcia/k8s-issuer-auth:latest}"
CENTRAL_API_PORT=6550
REMOTE_API_PORT=6551
CENTRAL_CLUSTER="central"
REMOTE_CLUSTER="remote-1"

# The issuer URL that will appear in JWTs from the remote cluster.
# We use host.k3d.internal so it's reachable from inside the central cluster.
REMOTE_ISSUER="https://host.k3d.internal:${REMOTE_API_PORT}"

info() { echo "==> $*"; }
cleanup() {
    info "Cleaning up clusters..."
    k3d cluster delete "$CENTRAL_CLUSTER" 2>/dev/null || true
    k3d cluster delete "$REMOTE_CLUSTER" 2>/dev/null || true
}

if [[ "${1:-}" == "cleanup" ]]; then
    cleanup
    exit 0
fi

trap cleanup EXIT

# ─── Create clusters ───────────────────────────────────────────────────────────

info "Creating central cluster..."
k3d cluster create "$CENTRAL_CLUSTER" \
    --api-port "$CENTRAL_API_PORT" \
    --k3s-arg "--tls-san=host.k3d.internal@server:0" \
    --no-lb \
    --wait

info "Creating remote cluster with custom issuer..."
k3d cluster create "$REMOTE_CLUSTER" \
    --api-port "$REMOTE_API_PORT" \
    --k3s-arg "--tls-san=host.k3d.internal@server:0" \
    --k3s-arg "--kube-apiserver-arg=service-account-issuer=${REMOTE_ISSUER}@server:0" \
    --no-lb \
    --wait

# ─── Import image into both clusters ──────────────────────────────────────────

info "Building image..."
docker build -t "$IMAGE" .

info "Importing image into clusters..."
k3d image import "$IMAGE" -c "$CENTRAL_CLUSTER"
k3d image import "$IMAGE" -c "$REMOTE_CLUSTER"

# ─── Extract remote cluster CA ────────────────────────────────────────────────

info "Extracting remote cluster CA certificate..."
REMOTE_CA_FILE=$(mktemp)
kubectl --context "k3d-${REMOTE_CLUSTER}" config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$REMOTE_CA_FILE"

# ─── Verify OIDC discovery is working ─────────────────────────────────────────

info "Testing OIDC discovery on remote cluster..."
# From the host, the API server is on localhost:$REMOTE_API_PORT
DISCOVERY_URL="https://localhost:${REMOTE_API_PORT}/.well-known/openid-configuration"
if curl -sk "$DISCOVERY_URL" | grep -q '"issuer"'; then
    info "OIDC discovery OK"
    curl -sk "$DISCOVERY_URL" | python3 -m json.tool 2>/dev/null || true
else
    echo "WARNING: OIDC discovery not available at $DISCOVERY_URL"
    echo "k3d may not support this — the test will use direct JWKS URL instead."
fi

# Get JWKS URL from discovery (or construct it)
JWKS_URL="${REMOTE_ISSUER}/openid/v1/jwks"
info "JWKS URL: $JWKS_URL"

# ─── Deploy server on central cluster ─────────────────────────────────────────

info "Deploying server on central cluster..."
kubectl config use-context "k3d-${CENTRAL_CLUSTER}"

# Create a secret with the remote cluster's CA
kubectl create namespace k8s-issuer-auth 2>/dev/null || true
kubectl -n k8s-issuer-auth create secret generic remote-ca \
    --from-file=remote-1.pem="$REMOTE_CA_FILE" \
    --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install k8s-issuer-auth-server charts/server \
    --namespace k8s-issuer-auth \
    --create-namespace \
    --set image.pullPolicy=Never \
    --set-json "config.trustedIssuers=[{
        \"name\": \"remote-1\",
        \"issuerURL\": \"${REMOTE_ISSUER}\",
        \"jwksURL\": \"${JWKS_URL}\",
        \"caBundle\": \"/etc/issuer-ca/remote-1.pem\",
        \"allowedServiceAccounts\": [{
            \"namespace\": \"default\",
            \"name\": \"k8s-issuer-auth-client\"
        }]
    }]" \
    --set-json 'extraVolumes=[{"name":"issuer-ca","secret":{"secretName":"remote-ca"}}]' \
    --set-json 'extraVolumeMounts=[{"name":"issuer-ca","mountPath":"/etc/issuer-ca","readOnly":true}]'

info "Waiting for server to be ready..."
kubectl -n k8s-issuer-auth rollout status deployment/k8s-issuer-auth-server --timeout=60s

# Get the server's cluster IP
SERVER_IP=$(kubectl -n k8s-issuer-auth get svc k8s-issuer-auth-server -o jsonpath='{.spec.clusterIP}')
info "Server ClusterIP: $SERVER_IP"

# ─── Deploy client on remote cluster ──────────────────────────────────────────

info "Deploying client on remote cluster..."
kubectl config use-context "k3d-${REMOTE_CLUSTER}"

# The client in the remote cluster can't reach the central cluster's ClusterIP
# directly. For the test, we'll expose the server via NodePort or use k3d networking.
# Since both k3d clusters share the Docker network, we can use the central
# cluster's server container IP.

# Get the central server container's IP on the k3d network
CENTRAL_SERVER_NODE=$(docker inspect "k3d-${CENTRAL_CLUSTER}-server-0" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' | head -1)
info "Central cluster node IP: $CENTRAL_SERVER_NODE"

# The server runs as a NodePort or we can use the node IP + the pod's host port
# Simplest: use the node IP and the service's NodePort
kubectl config use-context "k3d-${CENTRAL_CLUSTER}"
kubectl -n k8s-issuer-auth patch svc k8s-issuer-auth-server -p '{"spec":{"type":"NodePort"}}'
NODE_PORT=$(kubectl -n k8s-issuer-auth get svc k8s-issuer-auth-server -o jsonpath='{.spec.ports[0].nodePort}')
SERVER_URL="http://${CENTRAL_SERVER_NODE}:${NODE_PORT}"
info "Server URL for client: $SERVER_URL"

kubectl config use-context "k3d-${REMOTE_CLUSTER}"

helm upgrade --install k8s-issuer-auth-client charts/client \
    --set image.pullPolicy=Never \
    --set "serverURL=${SERVER_URL}" \
    --set "interval=10s"

info "Waiting for client to start..."
kubectl rollout status deployment/k8s-issuer-auth-client --timeout=60s

# ─── Check results ────────────────────────────────────────────────────────────

info "Checking client logs (waiting 15s for first request)..."
sleep 15

CLIENT_POD=$(kubectl get pods -l app.kubernetes.io/name=k8s-issuer-auth-client -o jsonpath='{.items[0].metadata.name}')
kubectl logs "$CLIENT_POD" --tail=20

info ""
info "Checking server logs..."
kubectl config use-context "k3d-${CENTRAL_CLUSTER}"
SERVER_POD=$(kubectl -n k8s-issuer-auth get pods -l app.kubernetes.io/name=k8s-issuer-auth-server -o jsonpath='{.items[0].metadata.name}')
kubectl -n k8s-issuer-auth logs "$SERVER_POD" --tail=20

info ""
info "Test complete! Check logs above for authentication results."
info "Run '$0 cleanup' to tear down clusters."

# Disable trap so clusters stay up for inspection
trap - EXIT
info "Clusters left running for inspection. Run: $0 cleanup"

rm -f "$REMOTE_CA_FILE"
