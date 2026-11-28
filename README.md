# TRC-20 Webhook Gateway — Security Engineering Demonstration

A Go-based **webhook ingestion prototype** for TRC-20-style transaction notifications, using HMAC-SHA256 request authentication, Redis duplicate suppression and a file-based secret compatible with Vault Agent injection.

> **Not a payment processor:** The repository does **not** verify TRON blockchain confirmations, transfer funds or credit a real ledger. `processFintechTransfer` is currently a placeholder that returns success. Use this repository only as a security-engineering demonstration until a real settlement/reconciliation layer is implemented and reviewed.

## Implemented components

| Component | Source | What it does |
|---|---|---|
| HTTP gateway | [`src/cmd/server/main.go`](src/cmd/server/main.go) | `POST /webhook/trc20`, `GET /healthz`, `GET /readyz`; body limit 1 MiB |
| Signature verification | [`src/internal/auth/verifier.go`](src/internal/auth/verifier.go) | HMAC-SHA256 comparison using `subtle.ConstantTimeCompare` |
| Duplicate suppression | [`src/cmd/server/main.go`](src/cmd/server/main.go) | Redis `SETNX` on `tx:<tx_hash>`; 5-minute PENDING lock, then 24-hour PROCESSED marker |
| Kubernetes configuration | [`k8s/base/`](k8s/base/) | Restricted container security context, probes, NetworkPolicy and Vault Agent injection annotations |
| Vault ACL example | [`vault/policies/webhook-gateway-policy.hcl`](vault/policies/webhook-gateway-policy.hcl) | Intended read-only scope for the webhook secret |
| Tests | [`src/cmd/server/main_test.go`](src/cmd/server/main_test.go), [`src/internal/auth/verifier_test.go`](src/internal/auth/verifier_test.go) | Concurrent replay scenario and signature verification tests |

## Architecture

1. A caller submits the *exact raw JSON request body* to `POST /webhook/trc20`, with an `X-TRC20-Signature` header containing the lowercase hexadecimal HMAC-SHA256 of that body.
2. The server reads its current shared secret from a file (`VAULT_SECRET_FILE`, default `/vault/secrets/webhook-secret`). A periodic poll supports rotation.
3. The signature is checked before decoding the JSON payload. A Redis lock keyed by transaction hash rejects competing/duplicate requests.
4. The demonstration handler calls the placeholder `processFintechTransfer`, then records the hash as PROCESSED. **A 200 OK does not mean an on-chain payment was verified.**

Expected JSON fields include `tx_hash`, `amount`, `token`, `to_address`, and `timestamp`. The amount uses `json.Number` rather than a floating-point value.

## Local development / tests

Requirements: **Go 1.22+** and a Redis server.

```bash
go test ./...
```

To run the Go server outside Kubernetes, provide a secret file with appropriate local file permissions and point the app to a Redis instance:

```bash
export REDIS_ADDR=localhost:6379
export VAULT_SECRET_FILE=/absolute/path/to/local/webhook-secret
export PORT=8080
go run ./src/cmd/server
```

`GET /healthz` responds when the process is reachable; **`GET /readyz` only succeeds when Redis is reachable and a nonempty secret has been loaded**.

The included [`docker-compose.yml`](docker-compose.yml) uses a **local Docker Compose secret file** (not a Vault Agent). First create a disposable development-only key, ensure the non-root container can read it, then start the stack:

```bash
mkdir -p local-secrets
openssl rand -hex 32 > local-secrets/webhook-secret
# Demo only: adjust local file ownership/permissions so container UID 65532 can read it.
# On a standard Linux Docker installation:
sudo chown 65532:65532 local-secrets/webhook-secret
sudo chmod 0400 local-secrets/webhook-secret
docker compose up --build
```

The `local-secrets/` directory is ignored by Git. Gateway and Redis ports bind to `127.0.0.1`, not every network interface. An optional `vault-dev` Compose profile runs a disposable Vault development server but does **not** automatically inject secrets into the gateway; the Kubernetes manifests demonstrate the separate Vault Agent integration. This is a lab setup, not a production deployment.

## Kubernetes quarantine policy interaction

When deployed with the [Falco remediation worker](https://github.com/egekarabey35/falco-runtime-security), both [the gateway allow policy](k8s/base/networkpolicy.yaml) and [the quarantine deny-all policy](k8s/base/quarantine-networkpolicy.yaml) must be applied. Kubernetes NetworkPolicy rules are **additive**: a deny-all policy cannot cancel an existing allow. Therefore the gateway allow-policy selector includes `security.quarantine NotIn ["true"]`. Once the worker adds `security.quarantine=true`, the normal allow policy stops selecting that pod while the quarantine deny-all policy selects it.

The [Kubernetes API policy-validation workflow](.github/workflows/k8s-policies.yml) checks these selectors against a disposable cluster. **Packet-level isolation** still requires a NetworkPolicy-enforcing CNI and assurance that no other allow policies select quarantined pods.

## Known limitations and future work

- **No on-chain verification:** The gateway accepts signed notifications but does not independently query a TRON node to verify finality, token contract or receiver.
- **No settlement implementation:** `processFintechTransfer` is a no-op placeholder; a real application would need an idempotent ledger integration.
- **Redis expiration / crash recovery:** The PENDING lock expires after five minutes; interrupted transactions and late replays need durable reconciliation and stronger lifecycle guarantees.
- **Partial input validation:** The current handler does not perform full semantic validation of hash, address, token, amount or timestamp. The `tx_hash` is trusted as supplied after signature verification.
- **Deployment prerequisites:** Kubernetes manifests use an explicitly local `trc20-gateway:local` image, not a published immutable digest. Build and load it into a Kind cluster (`docker build -t trc20-gateway:local .` and `kind load docker-image trc20-gateway:local --name <your-cluster>`), or publish and replace it with a real verified digest. Configure the Vault role and external Redis/Vault endpoints; these are not automatically provisioned by the manifests.
- **Observability & review:** Add structured redacted logging, metrics, threat modeling, Kubernetes integration tests and independent security review before any production use. Go unit tests and vet now run in [GitHub Actions](.github/workflows/go-ci.yml).

This project demonstrates layered webhook controls and explicit analysis of where those controls **are not yet sufficient** for production financial services.

## Verification evidence and troubleshooting

See the [verification and runbook](docs/verification-and-runbook.md) for successful CI links, reviewed checks, limitations and diagnostic steps.
