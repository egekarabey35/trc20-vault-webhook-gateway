# Verification evidence and troubleshooting

Reviewed 2026-11-28. Source revision: `7fa8e3f`.

## Observed successful GitHub Actions runs

- https://github.com/egekarabey35/trc20-vault-webhook-gateway/actions/runs/41743804113
- https://github.com/egekarabey35/trc20-vault-webhook-gateway/actions/runs/41743803960

## Review and operating notes

- Linked successful workflow covers Go race-enabled tests, vet, container build, Compose and Redis smoke test. Another run validates NetworkPolicy API objects.
- Troubleshooting in a disposable lab: inspect /healthz and /readyz separately, confirm Redis reachability, compare the signature against the exact raw request body and inspect replay responses.
- Never log shared secrets, signatures or sensitive request payloads. Use dedicated test secrets only.
- Duplicate suppression has finite TTLs. No permanent ledger, on-chain settlement or production load benchmark is asserted.

AI-assisted documentation update. The cited workflow runs predate this documentation commit; check current Actions status separately.
