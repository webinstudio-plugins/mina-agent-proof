# `MinaAgentProof` — Complete Build, Verification & QA Report

- **Generated:** `2026-12-14 KST`
- **Project:** **`MinaAgentProof`** (`@webinstudio/mina-agent-proof`, MIT Open-Source)
- **Target Grant:** **Mina Builders Grants Program (o1Labs)** — `https://minaprotocol.com/builder-grants-program` · `https://o1labs.typeform.com/to/rXo2gX1B`
- **Attributed Entity (Tax & Privacy Firewall Verified):** **WebinStudio** (`웹인스튜디오`, Business Reg. `145-65-00656`, Est. `2025-07-15`, Founder `Juhan Lee`, Republic of Korea)
- **Execution Mode:** 100% Native Antigravity · CPU-Only (`CUDA_VISIBLE_DEVICES=""`, `OMP_NUM_THREADS=2`, `setNumberOfWorkers(2)`, `vitest --maxWorkers=2`) · 100% Local (zero GitHub push, zero live Typeform submission).

---

## 1. Deliverable Inventory (All Verified On Disk)

| Deliverable | Absolute Path | Status |
| :--- | :--- | :---: |
| Competition Intelligence | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\COMPETITION_INTEL.md` | ✅ Verified |
| Dual-Tier Copy-Paste Pack (`$5K` / `$25K`) | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\MINA_GRANT_APPLICATION_COPYPASTE.md` | ✅ Verified |
| Devnet Deploy & Submit Runbook | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\DEPLOY_AND_SUBMIT.md` | ✅ Verified |
| Developer README | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\README.md` | ✅ Verified |
| MIT License | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\LICENSE` | ✅ Verified |
| 8-Slide 16:9 Reviewer PDF Deck | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\release\WebinStudio_MinaAgentProof_Grant_Deck.pdf` | ✅ 8p · 0/8 Overflow · Visual QA PASS |
| TypeScript + `o1js@3.1.0` SDK | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\sdk\` | ✅ `tsc` 0 err · `build` 0 err · `23/23` PASS |
| Build & Verification Report | `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\BUILD_REPORT.md` | ✅ Verified |

---

## 2. TypeScript, Build & Vitest Verification Summary

- **Runtime:** Node `v24.22.1`, npm `11.19.1`, `o1js@3.1.0`, TypeScript `5.8.x`, Vitest `3.2.7`
- **`npm run typecheck` (`tsc --noEmit`):** **`0` errors**
- **`npm run build` (`tsc -p tsconfig.json`):** **`0` errors** (emits ESM `.js`, `.d.ts`, and sourcemaps into `sdk/dist/`)
- **`npm test` (`vitest run --maxWorkers=2`):** **4 / 4 test files · 23 / 23 tests `100% PASS`** (`33.84 s` total)
  - `tests/agent-policy-zkapp.test.ts` — **`8 / 8 PASS`** (`Mina.LocalBlockchain`: 8/8 state slots, private `policyCommitment`, private `MerkleMap` allowlist + owner revocation, per-tx/epoch cap enforcement + `rolloverEpoch`, strict monotonic nonce anti-replay, firewall verdict + Pasta Schnorr sig check, emergency `freezePolicy` kill-switch)
  - `tests/deliverable-escrow-zkapp.test.ts` — **`5 / 5 PASS`** (`Mina.LocalBlockchain`: real native MINA balance locking & payout, 2-milestone exact 0-nanomina-dust settlement, deliverable Poseidon commitment mismatch rejection, 0-dust final-milestone enforcement, 3-party arbiter exact 0-dust split, protocol `globalSlotSinceGenesis` timeout refund)
  - `tests/firewall-x402-audit.test.ts` — **`9 / 9 PASS`** (benign EN/KR, EN injection, KR injection, Base64 EN/KR obfuscation, URL layered injection, Zero-Width/BiDi Trojan chars, Cyrillic/Greek homoglyph spoofing, Mina `B62q` address poisoning, live Node `http.createServer` `402 -> 200 / 403` + replay/underpay block + Ed25519/SHA-256 tamper detection)
  - `tests/zkprogram-snark.test.ts` — **`1 / 1 PASS`** (**Real Pickles/Kimchi zk-SNARK** `AgentPolicyProgram.compile()` + `proveSpendCompliance()` + `verifyAgentPolicyProof()` (`verified: true`) + rogue-vendor circuit constraint rejection under `setNumberOfWorkers(2)`)

---

## 3. Real `o1js@3.1.0` Circuit Row Counts & Pickles/Kimchi SNARK Benchmarks

Captured directly via `node ./dist/cli.js benchmark --snark` and `node ./dist/cli.js simulate` (`CUDA_VISIBLE_DEVICES=""`, `OMP_NUM_THREADS=2`, `setNumberOfWorkers(2)`):

### 3.1 Kimchi Circuit Gate/Row Analysis (`analyzeMethods()`)

| Contract / ZkProgram | Method | Verified Kimchi Rows | % of 65,536 Max Domain |
| :--- | :--- | :---: | :---: |
| `AgentPolicyZkApp` (`8/8` fields) | `initializePolicy` | `1,057` | `1.6%` |
| `AgentPolicyZkApp` (`8/8` fields) | `authorizeAgentSpend` | **`7,144`** | **`10.9%`** |
| `AgentPolicyZkApp` (`8/8` fields) | `rolloverEpoch` | `990` | `1.5%` |
| `AgentPolicyZkApp` (`8/8` fields) | `updateVendorAllowlist` | `1,011` | `1.5%` |
| `AgentPolicyZkApp` (`8/8` fields) | `freezePolicy` | `999` | `1.5%` |
| `DeliverableEscrowZkApp` (`8/8` fields) | `createAndFundEscrow` | `2,323` | `3.5%` |
| `DeliverableEscrowZkApp` (`8/8` fields) | `submitDeliverable` | `1,045` | `1.6%` |
| `DeliverableEscrowZkApp` (`8/8` fields) | `approveAndReleaseMilestone` | **`1,733`** | **`2.6%`** |
| `DeliverableEscrowZkApp` (`8/8` fields) | `raiseDispute` | `1,038` | `1.6%` |
| `DeliverableEscrowZkApp` (`8/8` fields) | `resolveDispute` | `2,325` | `3.5%` |
| `DeliverableEscrowZkApp` (`8/8` fields) | `claimTimeoutRefund` | `1,666` | `2.5%` |
| **`AgentPolicyProgram` (`ZkProgram`)** | **`proveSpendCompliance`** | **`4,677`** | **`7.1%`** |

### 3.2 Real Pickles/Kimchi SNARK & Subsystem Performance

| Subsystem / Command | Verified Metric | Peak RSS RAM |
| :--- | :--- | :---: |
| **`AgentPolicyProgram` Real SNARK Compile** | **`1,890.2 ms`** (`workers = 2`, cached SRS) | `1,260.2 MB` (`1.23 GB < 1.5 GB`) |
| **`AgentPolicyProgram` Real SNARK Prove** | **`15,382.2 ms`** (`256`-lvl `MerkleMap` + Pasta Schnorr + `UInt64` + Poseidon) | `1,260.2 MB` (`1.23 GB < 1.5 GB`) |
| **`AgentPolicyProgram` Real SNARK Verify** | **`793.9 ms`** (`verified: true`) | `1,260.2 MB` (`1.23 GB < 1.5 GB`) |
| **Prompt & B62q Firewall (`1,000` scans)** | **`4,102 ops/sec`** · **`p99 = 0.6603 ms`** (`243.79 ms` total) | `< 100 MB` |
| **CLI `simulate` (`Mina.LocalBlockchain`)** | **`6,091.9 ms`** · `402 -> 403 -> 200` · 0-dust Escrow (`balance = 0`) | **`477.1 MB`** |
| **CLI `verify-chain`** | **`valid: true`**, `4 / 4` Ed25519 + SHA-256 entries verified | `< 90 MB` |

---

## 4. PDF Deck Rendering & Visual QA Stats

- **File:** `C:\Users\user\Desktop\work\수익실행_202612\mina-o1js-grants-25k\release\WebinStudio_MinaAgentProof_Grant_Deck.pdf`
- **Renderer:** Headless Chrome (`--disable-gpu`, CPU-only), `1280×720` exact 16:9 CSS `@page`
- **Size & Pages:** `511,284` bytes · **`8 / 8` pages**
- **DOM Overflow QA:** **`0 / 8` overflow** (`scrollWidth === 1280`, `scrollHeight === 720` on every slide)
- **Visual Inspection (`read_file` on all 8 rendered PNGs):**
  - Caught & fixed 1 minor SVG line/label crossing on Slide 3 (`HTTP 403` label repositioned cleanly below dashed coral arrow), re-rendered PDF, and re-verified Slide 3 PNG (`100%` clean).

---

## 5. Tax, Privacy & Native-Antigravity Firewall Audit

- Automated scan across all source files, Markdown docs, CLI outputs, and extracted PDF text:
  - Non-WebinStudio business entity references: **`0` hits**
  - External third-party agent CLI references/invocations: **`0` hits**
  - Live external Git pushes or live Typeform submissions: **`0` executed (100% local)**
