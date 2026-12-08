# 0trust-agent-federated-identity

Workbench 5 for [0trust.dev](https://0trust.dev): an agent federated identity lab built around a procure-to-pay journey.
A procurement agent gets an attested identity, is federated into ServiceNow and an Oracle ERP clone with 5-minute on-behalf-of tokens (RFC 8693),
risky steps wait for a human approval that cannot be misled, and an auditor verifies a signed, tamper-evident ledger mapped to ISO 27001 and SOX.

- Route: `https://new-lab.0trust.dev/agent-federated-identity`
- Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Missions: M1 identity and federation, M2 SoD and three-way match, M3 human in the loop, M4 evidence and revocation.

```bash
npm ci
npm test
npm run dev        # SPA on :5188, API on :6188
npm run smoke -- <base-url> [--expect-kms]   # live M1-M4 check against a deployed origin (see docs/ARCHITECTURE.md#operations)
```

Needs the `@c2pig/*` workspace packages from `c2pig/0trust.dev` (see `.github/workflows/ci.yml`).
