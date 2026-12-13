# Kubernetes verification steps (NOT EXECUTED in this environment)

**Status: NOT EXECUTED.** On 2026-12-14 the available environment had Docker 29.1.3 and a kubectl
client, but **no kind binary** and **no reachable cluster** (`kubectl cluster-info` failed against the
configured context `k3d-p2dp`). The commands below are the exact sequence to run on a machine with
Docker, kind, kubectl and network access. Do not claim these checks passed until the outputs are
saved under `docs/evidence/`.

## 1. Create the cluster and install Calico

```bash
kind version                      # expected: kind v0.33.0 (or another pinned version)
kind create cluster --name docvault --config k8s/kind-config.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.33.0/manifests/calico.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=300s
kubectl get nodes -o wide
```

## 2. Build and load the image

```bash
docker build -t docvault-api:k8s app
kind load docker-image docvault-api:k8s --name docvault
```

## 3. Create the Secret with throw-away values (never commit these)

```bash
export JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export FERNET_KEY="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
kubectl -n docvault create secret generic docvault-secrets \
  --from-literal=JWT_SECRET="$JWT_SECRET" \
  --from-literal=FERNET_KEY="$FERNET_KEY" \
  --dry-run=client -o yaml | kubectl apply -f -
unset JWT_SECRET FERNET_KEY
```

## 4. Apply manifests in order

```bash
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/10-rbac.yaml
kubectl apply -f k8s/20-deployment.yaml
kubectl apply -f k8s/30-service.yaml
kubectl apply -f k8s/40-netpol-default-deny.yaml
kubectl apply -f k8s/41-netpol-allow-api.yaml
kubectl -n docvault rollout status deployment/docvault --timeout=180s
kubectl -n docvault get pods,svc
```

## 5. Reach the app through the NetworkPolicy

```bash
kubectl create namespace clients
kubectl label namespace clients kubernetes.io/metadata.name=clients --overwrite
kubectl -n clients run api-client --image=curlimages/curl:8.10.1 \
  --labels=role=api-client --restart=Never --command -- sleep 3600
kubectl -n clients wait --for=condition=Ready pod/api-client --timeout=120s
kubectl -n clients exec api-client -- \
  curl -sS http://docvault.docvault.svc.cluster.local:5000/api/health
```

Expected: `{"status":"ok"}`. A pod **without** `role=api-client`, or a pod in another namespace,
must time out.

## 6. Check port-forward under default-deny ingress

```bash
kubectl -n docvault port-forward svc/docvault 5000:5000
# in another terminal:
curl -sS http://127.0.0.1:5000/api/health
```

**Record the actual result.** Depending on the CNI and how port-forward is implemented, the
default-deny ingress policy may block this path. If it fails, use the labelled client pod from step 5
or add an explicit, narrowly scoped allow rule; do not weaken the default-deny policy.

## 7. Admission control with Kyverno

```bash
kubectl create -f https://github.com/kyverno/kyverno/releases/download/v1.13.4/install.yaml
kubectl -n kyverno rollout status deployment/kyverno-admission-controller --timeout=300s
kubectl apply -f k8s/50-kyverno-disallow-latest.yaml
kubectl apply -f k8s/51-kyverno-require-limits.yaml
kubectl get clusterpolicy

# Must be rejected by Kyverno (:latest + no limits).
kubectl apply -f k8s/tests/bad-pod.yaml
# Expected: Error from server ... image tag ':latest' is not allowed / resource limits are required

# Must be admitted.
kubectl apply -f k8s/tests/good-pod.yaml
kubectl -n docvault get pod good-test
```

## 8. Save evidence

```bash
mkdir -p docs/evidence/k8s-2026-xx-xx
kubectl get nodes -o wide            > docs/evidence/k8s-2026-xx-xx/nodes.txt
kubectl -n docvault get pods,svc     > docs/evidence/k8s-2026-xx-xx/workloads.txt
kubectl -n docvault get networkpolicy> docs/evidence/k8s-2026-xx-xx/netpol.txt
kubectl get clusterpolicy            > docs/evidence/k8s-2026-xx-xx/kyverno.txt
# plus the exact outputs of steps 5, 6 and 7 (including the rejection message).
```

## 9. Cleanup

```bash
kubectl delete -f k8s/tests/good-pod.yaml --ignore-not-found
kind delete cluster --name docvault
```
