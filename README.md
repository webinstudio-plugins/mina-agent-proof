# MinaAgentProof (`@webinstudio/mina-agent-proof`)

> **Zero-Knowledge AI Agent Spend-Policy, Private Vendor-Allowlist & Deliverable-Attestation zkApp + `x402` Private Payment Guard built in Pure TypeScript `o1js` (v3.1.0)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![o1js](https://img.shields.io/badge/o1js-3.1.0-orange.svg)](https://github.com/o1-labs/o1js)
[![Tests](https://img.shields.io/badge/Vitest-23%2F23%20PASS-brightgreen.svg)](#verification--benchmarks)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6.svg)](#quick-start)

Built by **WebinStudio** (`웹인스튜디오`, Business Reg. `145-65-00656`, Founder `Juhan Lee`, Republic of Korea) for the **Mina Builders Grants Program (o1Labs)**.

---

## Why `MinaAgentProof`?

When enterprises deploy autonomous AI agents with HTTP `x402` payment capabilities on public transparent chains (Ethereum, Base, Solana), on-chain policy contracts immediately leak **confidential vendor lists, per-transaction caps, daily budgets, and API pricing** to competitors.

**`MinaAgentProof`** solves this natively on **Mina Protocol** using pure TypeScript **`o1js`**: an AI agent proves all **four compliance invariants in zero knowledge** while publishing only minimal **8-field Poseidon & MerkleMap commitments** on Mina:

1. **Private Spend Caps (`UInt64` checked arithmetic):** `0 < payment <= perTxCap` AND `epochSpent + payment <= epochCap` — exact caps stay hidden inside `policyCommitment = Poseidon(agentPubKey, perTxCap, epochCap)`.
2. **Private Vendor Allowlist (`MerkleMap` + `MerkleMapWitness`):** Proves `recipient ∈ private 256-level MerkleMap` without revealing a single vendor `B62q...` address on-chain, with instant owner-signed root rotation & revocation.
3. **Anti-Replay, Pasta Schnorr Auth & Firewall Binding:** Enforces strictly monotonic `nonce`, domain-separated Pasta-curve `Signature.verify`, emergency owner `freezePolicy` circuit-breaker, and cryptographic binding of prompt firewall verdicts (`EN / KR / Base64 / URL / Zero-Width / BiDi / Homoglyph / Mina B62q Address Poisoning`).
4. **Deliverable-Attested 0-Dust Milestone Escrow (`DeliverableEscrowZkApp`):** Locks native MINA via `AccountUpdate.createSigned`, verifies `submittedDeliverableCommitment === expectedDeliverableCommitment` (lossless SHA-256 -> Poseidon), enforces mathematically exact **0-nanomina dust** final settlement, supports 3-party arbiter dispute splitting, and enforces trustless timeout refunds via Mina protocol consensus (`this.network.globalSlotSinceGenesis.requireBetween(...)`).

---

## Architecture & Mina 8-Field State Budgets

```text
AI Agent / Client (TypeScript Node.js / Browser)
  │
  ├── 1. Deterministic Firewall (< 0.7 ms p99)
  │      EN/KR injection · Base64/URL decode · Zero-Width/BiDi · Homoglyphs · B62q Poisoning
  │
  ├── 2. HTTP x402 Guard (402 Payment Required -> 200 OK / 403 Forbidden)
  │      Exchanges Mina commitments (never leaks vendor list or spend caps!)
  │
  ├── 3. Client-Side Pickles/Kimchi ZkProgram (AgentPolicyProgram — 4,677 Kimchi rows)
  │      Proves caps + MerkleMap witness + Pasta Schnorr sig + deliverable Poseidon hash
  │
  ├── 4. On-Chain Mina zkApps (Strict 8 / 8 On-Chain Field Slots Each!)
  │      ├─ AgentPolicyZkApp: ownerKeyHash · policyCommitment · vendorAllowlistRoot ·
  │      │                    epochId · epochSpent · nonce · auditChainRoot · frozen
  │      └─ DeliverableEscrowZkApp: partiesHash · totalAmount · releasedAmount ·
  │                                 remainingMilestones · deadlineSlot ·
  │                                 expectedDeliverableCommitment ·
  │                                 submittedDeliverableCommitment · escrowStatus
  │
  └── 5. Tamper-Evident Ed25519 + SHA-256 Off-Chain Audit Chain
         Cryptographically linked 1:1 with on-chain Mina Poseidon `auditChainRoot`
```

---

## Repository Layout

```text
mina-o1js-grants-25k/
├── README.md                                  # Project overview, architecture & quick start
├── LICENSE                                    # MIT License (WebinStudio)
├── COMPETITION_INTEL.md                       # Verified o1Labs grant tiers, 18 Typeform fields & Mina RPC status
├── MINA_GRANT_APPLICATION_COPYPASTE.md        # Dual-tier ($5K Exploration / $25K Builder) exact Typeform copy
├── DEPLOY_AND_SUBMIT.md                       # Devnet deployment (zkapp-cli / o1js) & submission checklist
├── BUILD_REPORT.md                            # Complete verification, benchmark, RAM & QA report
├── release/
│   └── WebinStudio_MinaAgentProof_Grant_Deck.pdf  # 8-slide 16:9 print-ready reviewer PDF deck
└── sdk/                                       # @webinstudio/mina-agent-proof (TypeScript + o1js 3.1.0)
    ├── package.json
    ├── tsconfig.json
    ├── vitest.config.ts
    ├── src/
    │   ├── contracts/
    │   │   ├── types.ts                       # Domain tags, Poseidon/SHA-256 commitments, VendorAllowlistBook
    │   │   ├── AgentPolicyZkApp.ts            # 8/8-field private spend policy & MerkleMap allowlist zkApp
    │   │   ├── DeliverableEscrowZkApp.ts      # 8/8-field 0-dust native MINA milestone escrow zkApp
    │   │   ├── AgentPolicyProgram.ts          # Off-chain Pickles/Kimchi ZkProgram prover & verifier
    │   │   └── index.ts
    │   ├── security/firewall.ts               # Bilingual EN/KR + obfuscation + B62q poisoning firewall
    │   ├── x402/middleware.ts                 # HTTP 402 -> 200 / 403 guard + Node HTTP server adapter
    │   ├── audit/auditChain.ts                # Ed25519 + SHA-256 tamper-evident audit ledger
    │   ├── cli.ts                             # CLI: simulate | verify-chain | benchmark [--snark]
    │   └── index.ts
    └── tests/
        ├── agent-policy-zkapp.test.ts         # 8 tests on Mina.LocalBlockchain
        ├── deliverable-escrow-zkapp.test.ts   # 5 tests on Mina.LocalBlockchain (real MINA & slot timeouts)
        ├── firewall-x402-audit.test.ts        # 9 tests (firewall vectors, live HTTP server, Ed25519 tamper check)
        └── zkprogram-snark.test.ts            # Real Pickles/Kimchi SNARK compile + prove + verify test
```

---

## Quick Start

Requires **Node.js `>= 22.19.5`** (verified on Node `v24.22.1`, CPU-only).

```bash
cd sdk
npm install
npm run typecheck      # tsc --noEmit (0 errors)
npm run build          # emits ESM + .d.ts into dist/
npm test               # Vitest 23/23 PASS (--maxWorkers=2)
```

### CLI Commands

```bash
# 1. Full local end-to-end simulation (Mina.LocalBlockchain + x402 HTTP 402/403/200 + 0-dust Escrow)
node ./dist/cli.js simulate --out ./audit_sample.json

# 2. Offline Ed25519 + SHA-256 audit chain integrity verification
node ./dist/cli.js verify-chain ./audit_sample.json

# 3. Firewall throughput, Kimchi circuit row analysis & real Pickles/Kimchi SNARK benchmark
node ./dist/cli.js benchmark --snark
```

---

## Verification & Benchmarks

All measurements recorded locally on CPU-only hardware (`CUDA_VISIBLE_DEVICES=""`, `OMP_NUM_THREADS=2`, `setNumberOfWorkers(2)`, Node `v24.22.1`, `o1js@3.1.0`):

| Metric / Component | Measured Result |
| :--- | :--- |
| **TypeScript Strict Check (`tsc --noEmit`)** | **`0` errors** |
| **SDK Build (`npm run build`)** | **`0` errors** (ESM + `.d.ts` + sourcemaps) |
| **Vitest Suite (`vitest run --maxWorkers=2`)** | **`23 / 23` PASS (`100%`)** in `33.84 s` (4/4 test files) |
| **`AgentPolicyZkApp.authorizeAgentSpend` Circuit** | **`7,144` Kimchi rows** (`8/8` on-chain fields) |
| **`DeliverableEscrowZkApp.approveAndReleaseMilestone`** | **`1,733` Kimchi rows** (`8/8` on-chain fields, `0` nanomina dust) |
| **`AgentPolicyProgram.proveSpendCompliance` (`ZkProgram`)** | **`4,677` Kimchi rows** (`7.1%` of `65,536` max Kimchi domain) |
| **Real Pickles/Kimchi SNARK Compile / Prove / Verify** | **Compile `1,890.2 ms` · Prove `15,382.2 ms` · Verify `793.9 ms` (`verified: true`)** |
| **Prompt & B62q Address-Poisoning Firewall** | **`4,102 ops/sec` · `p99 = 0.6603 ms`** (1,000 iterations) |
| **Peak RSS Memory** | **`477.1 MB`** (`simulate`) · **`1,260.2 MB`** (`benchmark --snark`, `< 1.5 GB`) |

---

## License

MIT License © 2026 **WebinStudio** (`Juhan Lee`, Republic of Korea). See [`LICENSE`](./LICENSE).
