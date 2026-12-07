# Maqam Proof (وثيقة) - Phase 1 Launch Campaign Pack

> **Status:** `DRAFTED` (Do NOT publish live without `GLOBAL-PUBLISH-CALENDAR.json` slot reservation + Founder approval).
> **Voice & Hygiene:** Zero em-dashes (`U+2014` absent), zero fabricated metrics, authentic builder tone. All numbers sourced strictly from `docs/BENCHMARKS.md` and `docs/build-log.md`.
> **Verified M11-M13 Benchmarks:**
> - **`$0/mo` GCP Always Free `e2-micro`** (2 shared vCPUs, 953 MB RAM, 150-IOPS `pd-standard`): **6,916 RPS** (`0.29 s`, `0` errors, 46x raw disk IOPS), **126,049** dual hashes/s, **13.82 ms** 10k Merkle, **5.9 MB** Linux ELF.
> - **Local Dev (12T NVMe):** **23,697 RPS** (`0.08 s`, `0` errors), **1,020,365** dual hashes/s, **11.88 MB** live idle RAM.
> - **Enterprise Flagship GCP `c3-highcpu-22`** (22 vCPU Intel Xeon Platinum 8481C Sapphire Rapids AVX-512 + SHA-NI, `pd-ssd`, ~$0.01 Spot test): **55,944 RPS** (`0.04 s`, `p50 = 9.38 ms`, `0` errors), **7,806,696** dual hashes/s (**14.38 GB/s** streaming), **2.60 ms** 10k RFC 6962 Merkle build (**10.43 us** prove+verify), **344,071** offline Ed25519 batch verifies/s.
> - **WASM & Suite:** **92.4 KB** gzip (**212.4 KB** raw via `wasm-opt -Oz`, down from `748.8 KB` raw / `200.9 KB` gzip), `#![forbid(unsafe_code)]`, **36 Rust + 4 TS tests (`8/8 PASS`)**, RFC 6962 Consistency Proofs, Multi-SignerInfo CMS/X.509 (`CAdES`) for ITIDA Law 15/2004 + EU eIDAS.

---

## 1. Collision Guard Check (`GLOBAL-PUBLISH-CALENDAR.json`)

Checked against the central `GLOBAL-PUBLISH-CALENDAR.json` and `ops/social-hub/AGENTS.md`:

### Active Cross-Project Spacing Rules
| Platform / Group | Min Spacing (`all-projects`) | Daily Cap (Cairo) | Blocking / Prior Items | Scheduled Launch Slot (Cairo, UTC+2) |
|---|---:|---:|---|---|
| **Hacker News (`hacker_news`)** | **168h (7 days)** | 1 launch / project | `A2A-001-HN` (`2026-12-06`) + `LX-001-HN` (`2026-12-08`) | **`2026-12-21`** (clean post-cooldown launch slot per `GLOBAL-PUBLISH-CALENDAR.json`) |
| **Dev.to / Medium (`medium_devto`)** | **48h** | 1 / 48h | `MZ-009` (`Dec 7`), `LX-001` (`Dec 9`), `SF-A4` (`Dec 11`), `MZ-010` (`Dec 13`) | **`2026-12-21`** (synced with Show HN wave) |
| **LinkedIn (`linkedin`)** | **8h** (`24h` same topic) | **2 / day** | `Dec 7-15` cross-project slots (`MZ`, `SF`, `LX`) | **EN Post:** **`2026-12-21`**; **AR Post:** **`2026-12-22`** (`>= 24h` same-topic guard) |
| **X / Twitter (`x`)** | **1h** (`24h` same topic) | **5 / day** | Prior Dec 7-10 wave cleared | **`2026-12-21`** (4-tweet launch thread paired with Show HN + Dev.to) |
| **Reddit (`reddit`)** | Sub-pacing + anti-burst | 1 / sub / wave | `LX-001-REDDIT-RUST` (`2026-12-08`), `LX-001-REDDIT-LLAMA` (`2026-12-09`) | **`2026-12-21`** (`r/rust`, well clear of 7-day sub spacing, backed by live GCP benchmarks) |

### Collision Guard Notes
- **Target wave date is `2026-12-21`** (matching `GLOBAL-PUBLISH-CALENDAR.json`). Do NOT launch before reservation confirmation.
- **`4:1` `ecomm:safy` mix rule** applies only to shared personal IG/TikTok accounts (`@a7mdmu1`, `@csa7mdm`), not to technical/enterprise channels (`HN`, `r/rust`, `Dev.to`, `LinkedIn`, `X`).
- **`optimize` Floor-Until-72h Rule:** Keep empirical spacing floors locked until `analytics-history.jsonl` + Meta snapshots pass `>= 72h` and `>= 30` posts.
- **Pre-reserve command before publishing:** `mizan-publisher preflight <itemId>` then `reserve <itemId>`.

---

## 2. Cross-Link Organic Reach Mesh

Every outbound touchpoint feeds verifiable evidence, interactive zero-install proof, and commercial/dogfooding pathways without dead ends:

```text
  [HN / r/rust / X / LinkedIn]
         |
         v
  GitHub Repo (github.com/csa7mdm/maqam-proof)
    |-- README.md -----------------> docs/BENCHMARKS.md (7.81M hashes/s, 55,944 RPS flagship, 6,916 RPS $0 e2-micro)
    |-- README.md -----------------> Live Offline Verifier (https://csa7mdm.github.io/maqam-proof/)
    |-- Cargo workspace -----------> Mizan Testing & Telemetry (ops/verify.mjs 8/8 PASS -> docs/verify-metrics.jsonl)
    |-- Production Dogfooding -----> Warsha (warsha.maqam.dev) [Code, scripts & creator IP protection]
    |-- Commercial / ITIDA / eIDAS > Maqam Lab (https://maqam.dev | ahmed@maqam.dev) [White-label & HSM adapters]
         ^
         |
  [Dev.to / Hashnode Deep-Dive] ---> links back to Repo + BENCHMARKS.md + Live Verifier + Warsha + Mizan
```

| Node | Canonical URL / Path | Links Out To | Purpose in Funnel |
|---|---|---|---|
| **GitHub Repo** | `https://github.com/csa7mdm/maqam-proof` | `docs/BENCHMARKS.md`, Live Offline Verifier, `warsha.maqam.dev`, `maqam.dev`, Mizan (`github.com/csa7mdm/mizan`) | Technical trust anchor (`#![forbid(unsafe_code)]`, 36 Rust + 4 TS tests, `ops/verify.mjs`) |
| **Benchmarks Ledger** | `https://github.com/csa7mdm/maqam-proof/blob/main/docs/BENCHMARKS.md` | `crates/proof-core/examples/bench_suite.rs`, `shark_tank.rs`, `docs/verify-metrics.jsonl` | Empirical proof (`6,916 RPS` `$0` `e2-micro`, `23,697 RPS` 12T NVMe, `55,944 RPS` `c3-highcpu-22`) |
| **Offline Verifier** | `https://csa7mdm.github.io/maqam-proof/` | Repo + `sdk/ts` (`@maqam/proof`) + `crates/proof-wasm` | Zero-upload browser Dual `SHA-256 + BLAKE3` demo (`92.4 KB` gzip WASM, no CDN, no server) |
| **Warsha** | `https://warsha.maqam.dev` | Powered-by badge -> `maqam-proof` repo + live offline verifier | First live consumer protecting builder repos, ideas, and indie scripts |
| **Maqam Lab** | `https://maqam.dev` (`ahmed@maqam.dev`) | Enterprise white-label licensing, ITIDA Law 15/2004 & eIDAS TSA, `maqam-proof` | B2B/Enterprise conversion (banks, legaltech, media studios, air-gapped Docker) |
| **Mizan** | `https://github.com/csa7mdm/mizan` | `maqam-proof` (`ops/verify.mjs` 8/8 Testing Squad gate) | Cross-links Mizan verification discipline to Maqam Lab's Rust infrastructure |

---

## 3. Ready-to-Launch Channel Drafts

### 3.1 Hacker News (`Show HN`)

**Title (75 chars):**
`Show HN: Maqam Proof - Zero-knowledge timestamping in Rust/WASM (55.9k RPS)`

**URL:**
`https://github.com/csa7mdm/maqam-proof`

**Technical Comment (post immediately after submitting):**
```text
Hi HN, I built Maqam Proof (Watheeqa), a white-label proof-of-creation and cryptographic timestamping engine in Rust + WASM (`#![forbid(unsafe_code)]` across all workspace crates, 36 Rust + 4 TS tests, `8/8 PASS` gate).

Why I built it: we needed IP protection and mutual click-wrap NDAs for Warsha (warsha.maqam.dev) and MENA/EU enterprise workflows (Egypt ITIDA Law 15/2004 and EU eIDAS RFC 3161) without uploading raw source code, scripts, or documents to a server, and without per-document blockchain gas fees.

How the 2-of-3 evidence triad works:
1. Client-side Dual Digest (`SHA-256` + `BLAKE3`) runs in WASM (`92.4 KB` gzip / `212.4 KB` raw via `wasm-opt -Oz`, down from `748.8 KB` raw / `200.9 KB` gzip) or CLI (`mproof`, `3.13 MB`). The server only ever sees digests and salted party hashes.
2. Hourly RFC 6962 Merkle roots (`0x00`/`0x01` domain separation) + RFC 6962 §2.1.2 Consistency Proofs batch stamps and anchor via OpenTimestamps (`crates/proof-ots`) plus a tamper-evident `prev_batch_root` SQLite chain.
3. Pure-Rust RFC 3161 DER + Multi-SignerInfo CMS `SignedData` / X.509 (`CAdES`) verification (`crates/proof-tsa/src/cms_verify.rs`) validates `id-ct-TSTInfo`, `contentType`, `messageDigest`, `signingCertificateV2` cert-hash pinning, and RSA PKCS#1 v1.5 / ECDSA P-256 signatures.

Measured throughput (Group-Commit SQLite WAL `shark_tank`, 2,000 concurrent authenticated `POST /v1/stamps` across 20 tenants):
- `$0/mo` GCP Always Free `e2-micro` (2 vCPU, 953 MB RAM, 150-IOPS disk, `5.9 MB` Linux ELF): **6,916 RPS** (`0.29 s`, `0` errors, 46x raw disk IOPS), `126,049` dual hashes/s, `13.82 ms` 10k Merkle.
- Local Dev (12T NVMe, `11.88 MB` live idle RAM): **23,697 RPS** (`0.08 s`, `0` errors), `1,020,365` dual hashes/s.
- Enterprise Flagship GCP `c3-highcpu-22` (22 vCPU Intel Xeon Platinum 8481C Sapphire Rapids AVX-512 + SHA-NI, `pd-ssd`, ~$0.01 Spot test): **55,944 RPS** (`0.04 s`, `p50 = 9.38 ms`, `0` errors), **7,806,696** dual hashes/s (**14.38 GB/s** streaming), **2.60 ms** 10k RFC 6962 Merkle build (`10.43 us` prove+verify), **344,071** offline Ed25519 batch verifies/s.

That puts a single static Rust binary 11x-110x faster than commercial TSA APIs (`50-500 RPS`) and Trillian/Rekor clusters (`1.5k-5k RPS`, `150-600 MB` RAM).

Live Offline Verifier (zero-upload, zero-CDN): https://csa7mdm.github.io/maqam-proof/
Reproduce locally: `cargo run --release --example bench_suite -p proof-core`
Enterprise / white-label contact: ahmed@maqam.dev | https://maqam.dev

What I want you to tear apart:
1. Check `crates/proof-tsa/src/cms_verify.rs` for any ASN.1/DER or Multi-SignerInfo CMS `SignedData` edge cases against real-world CAs.
2. Poke holes in the Group-Commit SQLite WAL coalescer and `prev_batch_root` chain.
3. Drop your hardware numbers from `bench_suite` in the comments (especially ARM64 / Graviton).
```

---

### 3.2 Reddit (`r/rust`)

**Title:**
`Maqam Proof: #![forbid(unsafe_code)] Rust + WASM timestamping engine (55.9k RPS on c3-highcpu-22, 6,916 RPS on $0 GCP e2-micro, 92.4 KB WASM)`

**Body:**
```markdown
Hey `r/rust`,

I just completed the M11-M13 release hardening and live GCP benchmarks for **Maqam Proof** (`maqam-proof`), a multi-tenant white-label proof-of-creation, Click-Wrap NDA, and RFC 6962 Merkle evidence engine built in pure Rust + WASM with `#![forbid(unsafe_code)]` across the workspace (`36` Rust tests + `4` TS tests, `8/8 PASS`).

- Repo: https://github.com/csa7mdm/maqam-proof
- Live Offline Verifier (zero-CDN, zero-upload): https://csa7mdm.github.io/maqam-proof/
- Full Benchmarks: https://github.com/csa7mdm/maqam-proof/blob/main/docs/BENCHMARKS.md

### Architecture (7 crates + TS SDK + offline HTML verifier)
- `proof-core`: `DualDigest` (`sha2` + `blake3`), O(n) RFC 6962 Merkle trees (`0x00`/`0x01` domain separation) + **RFC 6962 §2.1.2 Consistency Proofs**, crypto-agile `Signer` trait (`Ed25519Signer` + `MlDsa65` PQC stub), and offline-verifiable LTV `ProofReceipt` v1 (`verify_batch`).
- `proof-tsa`: Pure-Rust RFC 3161 DER + **Multi-SignerInfo CMS `SignedData` / X.509 (`CAdES`)** verification (`cms`, `x509-cert`, `rsa`, `p256`, `der`) ready for Egypt ITIDA Law 15/2004 and EU eIDAS. Enforces `id-ct-TSTInfo`, canonical `0x31` `SET OF` re-encoding, and `signingCertificateV2` pinning.
- `proof-ots` + `proof-nda`: `.ots` offline verifier + Click-Wrap Mutual NDA receipt generator with salted `hash_party_id` (zero PII).
- `proof-server`: Axum + Tokio + bundled `rusqlite` WAL multi-tenant API (`5.9 MB` Linux ELF, `11.88 MB` live idle RAM) with Group-Commit coalescing, `ConstantTimeEq` SHA-256 auth, `AdminAuth` on `/metrics`, composite `(tenant_id, ...)` PKs, and tamper-evident `prev_batch_root` chain.
- `proof-wasm` + `proof-cli` (`mproof`): Browser WASM shrunk to **92.4 KB gzip / 212.4 KB raw** via Cargo feature split + `wasm-opt -Oz` (down from `748.8 KB` raw / `200.9 KB` gzip), plus a `3.13 MB` static CLI.

### Measured Benchmarks (from `1,995` to `55,944` RPS)
Workload (`shark_tank`): 2,000 concurrent authenticated `POST /v1/stamps` across 20 isolated tenants on disk-backed SQLite WAL + Ed25519 + rate limiter + Mock TSA:

- **`$0/mo` GCP Always Free `e2-micro`** (2 vCPU, 953 MB RAM, 150-IOPS `pd-standard`): **6,916 RPS** (`0.29 s`, `0` errors, 46x raw disk IOPS), **126,049** dual hashes/s, **13.82 ms** 10k Merkle, **5.9 MB** ELF.
- **Local Dev (12T NVMe):** **23,697 RPS** (`0.08 s`, `0` errors), **1,020,365** dual hashes/s, **11.88 MB** live idle RAM.
- **Flagship GCP `c3-highcpu-22`** (22 vCPU Sapphire Rapids Xeon 8481C AVX-512 + SHA-NI, `pd-ssd`, ~$0.01 Spot test): **55,944 RPS** (`0.04 s`, `p50 = 9.38 ms`, `0` errors), **7,806,696** dual hashes/s (**14.38 GB/s** streaming), **2.60 ms** 10k Merkle build (**10.43 us** prove+verify), **344,071** offline Ed25519 batch verifies/s.

Compared to commercial TSA APIs (`50-500 RPS`) and Trillian/Rekor clusters (`1.5k-5k RPS`, `150-600 MB` RAM), that is **11x-110x faster** in a single binary.

### Reproduce in 1 line
```bash
cargo run --release --example bench_suite -p proof-core
```
*(Full gate: `node ops/verify.mjs` -> `8/8 PASS`)*

Feedback welcome on `crates/proof-tsa/src/cms_verify.rs` and `crates/proof-server/src/store.rs`. Enterprise inquiries: `ahmed@maqam.dev` | `https://maqam.dev`.
```

---

### 3.3 Dev.to / Hashnode Deep-Dive Outline & Intro

**Title:**
`From 1,995 to 55,944 RPS on Disk SQLite WAL in 11.88 MB RAM: Building a Zero-Knowledge Proof Engine in Rust + WASM`

**Canonical Tags:** `rust`, `sqlite`, `cryptography`, `webassembly`

**Ready-to-Publish Intro:**
```markdown
Most timestamping and digital-proof SaaS tools make two expensive assumptions: first, that you are willing to upload your raw source code, screenplay, or contract to their server; second, that you need a heavy cluster (`150-600 MB` RAM, `1.5k-5k RPS` on Trillian/Rekor) or slow commercial TSA APIs (`50-500 RPS`) to prove a file existed at time T.

While building **Maqam Proof** (`maqam-proof`), the evidence engine powering **Warsha** (`warsha.maqam.dev`) and built for Egypt ITIDA Law 15/2004 and EU eIDAS workflows (`ahmed@maqam.dev` / `https://maqam.dev`), we wanted the opposite:

- **Zero raw IP on the server:** Client-side `SHA-256` + `BLAKE3` in WASM (**92.4 KB** gzip / **212.4 KB** raw via `wasm-opt -Oz`, down from `748.8 KB` raw / `200.9 KB` gzip) or CLI (`3.13 MB`).
- **2-of-3 verifiable evidence:** Hourly RFC 6962 Merkle roots + **Consistency Proofs** anchored via OpenTimestamps (`$0` gas), pure-Rust **Multi-SignerInfo CMS `SignedData` + X.509 (`CAdES`)** verification, and cryptographic Click-Wrap Mutual NDAs.
- **11x-110x faster in a `5.9 MB` Linux ELF (`11.88 MB` live idle RAM):**
  - **`$0/mo` GCP Always Free `e2-micro`** (2 vCPU, 953 MB RAM, 150-IOPS disk): **6,916 RPS** (`0.29 s`, `0` errors, 46x raw disk IOPS), **126,049** dual hashes/s, **13.82 ms** 10k Merkle.
  - **Local Dev (12T NVMe):** **23,697 RPS** (`0.08 s`, `0` errors), **1,020,365** dual hashes/s.
  - **Flagship GCP `c3-highcpu-22`** (22 vCPU Sapphire Rapids AVX-512 + SHA-NI, `pd-ssd`, ~$0.01 Spot test): **55,944 RPS** (`0.04 s`, `p50 = 9.38 ms`, `0` errors), **7,806,696** dual hashes/s (**14.38 GB/s** streaming), **2.60 ms** 10k Merkle build (**10.43 us** prove+verify), **344,071** offline Ed25519 batch verifies/s.

Every line is `#![forbid(unsafe_code)]` and backed by `36` Rust + `4` TS tests (`8/8 PASS`). Try the zero-upload offline verifier directly in your browser at https://csa7mdm.github.io/maqam-proof/ before reading how we tuned SQLite WAL from `1,995 RPS` to `55,944 RPS`.
```

**Article Outline (7 Sections):**
1. **Why Dual Hashing (`SHA-256 + BLAKE3`) in `92.4 KB` WASM Matters:** Zero-knowledge boundary, bit-for-bit cross-verification between Rust `blake3` and the zero-CDN pure-JS BLAKE3 in `https://csa7mdm.github.io/maqam-proof/`, and how Cargo feature splitting + `wasm-opt -Oz` shrank WASM from `748.8 KB` raw / `200.9 KB` gzip to `212.4 KB` raw / `92.4 KB` gzip.
2. **Inside `proof-core`: O(n) RFC 6962 Merkle Trees & Consistency Proofs:** `0x00`/`0x01` second-preimage resistance (`2.60 ms` 10k build / `10.43 us` prove+verify on `c3-highcpu-22`), RFC 6962 §2.1.2 Consistency Proofs, `344,071/s` Bos-Coster Ed25519 batch verification, and `Ed25519 -> ML-DSA-65` crypto-agility.
3. **From `1,995` to `23,697` to `55,944` RPS on Disk SQLite WAL:** Breaking down WAL pragmas, `prepare_cached`, and our Zero-Spin Group-Commit coalescer (`11.88 MB` idle RAM, `0` errors across 2,000 concurrent multi-tenant stamps).
4. **Tamper-Evident Batch Chains & Zero-PII Security:** `0002_batch_chain.sql` (`prev_batch_root`), `ConstantTimeEq` SHA-256 bearer auth, `AdminAuth` `/metrics` isolation, and durable `webhook_events` replay deduplication.
5. **No OpenSSL Allowed: Pure-Rust Multi-SignerInfo CMS `SignedData` + X.509 (`CAdES`):** Walking through `crates/proof-tsa/src/cms_verify.rs` (`id-ct-TSTInfo`, canonical `0x31` `SET OF` re-encoding, `signingCertificateV2` pinning, dual-signed eIDAS/ITIDA Law 15/2004 CA chains).
6. **Live Cloud Reality Check (`$0` `e2-micro` vs `~$0.01` Spot `c3-highcpu-22`):** How `e2-micro` sustains **6,916 RPS** on a 150-IOPS disk (46x raw IOPS), how Sapphire Rapids AVX-512 + SHA-NI hits **55,944 RPS** / **14.38 GB/s**, and why that beats commercial TSA APIs (`50-500 RPS`) and Trillian/Rekor (`1.5k-5k RPS`, `150-600 MB` RAM) by `11x-110x`.
7. **Try It Offline in 30 Seconds:** `cargo run --release --example bench_suite -p proof-core`, `node ops/verify.mjs` (`36` Rust + `4` TS tests, `8/8 PASS`), and live browser verification at `https://csa7mdm.github.io/maqam-proof/`.

---

### 3.4 LinkedIn Founder Posts (English + Egyptian/MSA Arabic)

> **Scheduling Rule:** Post English (`2026-12-21`) and Arabic (`2026-12-22`) on separate days (`>= 24h` same-topic gap, `>= 8h` from any other LinkedIn post). Put external URLs in the **First Comment**.

#### Option A: English Post (Credibility, Enterprise & Warsha IP Protection)
```text
When a developer, filmmaker, or enterprise shares an early codebase, screenplay, or contract, they face an ugly trade-off: upload the raw file to a third-party server, or rely on slow TSA APIs (50-500 RPS) and heavy log clusters (150-600 MB RAM).

That is why we built Maqam Proof (Watheeqa), an open-source, white-label proof-of-creation and legal evidence engine in pure Rust + WASM (`#![forbid(unsafe_code)]`).

What makes it different for MENA/EU enterprises and creator platforms like Warsha (warsha.maqam.dev):

1. Zero raw IP leaves the device
Client-side SHA-256 + BLAKE3 runs in a 92.4 KB gzip WASM module (212.4 KB raw via wasm-opt -Oz, down from 748.8 KB raw / 200.9 KB gzip) or a 3.13 MB CLI. Our server never sees source code, scripts, or documents.

2. Bank-grade legal + public evidence
- Pure-Rust RFC 3161 Multi-SignerInfo CMS SignedData / X.509 (CAdES) verification ready for Egypt ITIDA (Law 15/2004) and EU eIDAS trusted CAs.
- Hourly RFC 6962 Merkle roots + Consistency Proofs anchored to Bitcoin via OpenTimestamps at $0 gas, backed by a tamper-evident batch chain.
- Cryptographic Click-Wrap Mutual NDAs with zero-PII party hashes.

3. 11x-110x faster than commercial TSA APIs & Trillian/Rekor
- $0/mo GCP Always Free e2-micro (953 MB RAM, 150-IOPS disk): 6,916 RPS (0.29 s, 0 errors, 46x raw disk IOPS), 126,049 dual hashes/s, 13.82 ms 10k Merkle, 5.9 MB Linux ELF.
- Local Dev (12T NVMe): 23,697 RPS (0.08 s, 0 errors), 1,020,365 dual hashes/s, 11.88 MB live idle RAM.
- Enterprise Flagship GCP c3-highcpu-22 (22 vCPU Sapphire Rapids AVX-512 + SHA-NI, ~$0.01 Spot test): 55,944 RPS (0.04 s, p50 = 9.38 ms, 0 errors), 7,806,696 dual hashes/s (14.38 GB/s streaming), 2.60 ms 10k Merkle (10.43 us prove+verify), 344,071 offline Ed25519 batch verifies/s.

Backed by 36 Rust + 4 TS tests (8/8 verification suite PASS) and a live zero-upload browser verifier.

GitHub repo, benchmarks, live verifier, and enterprise contact (ahmed@maqam.dev) in the first comment.

#RustLang #CyberSecurity #LegalTech #EgyptTech #IPProtection #WASM #OpenSource
```

**First Comment (English):**
```text
Live Offline Verifier (zero-upload): https://csa7mdm.github.io/maqam-proof/
Source code & 8/8 verification suite: https://github.com/csa7mdm/maqam-proof
Full benchmarks: https://github.com/csa7mdm/maqam-proof/blob/main/docs/BENCHMARKS.md
Enterprise & white-label (ahmed@maqam.dev): https://maqam.dev | Warsha: https://warsha.maqam.dev
```

---

#### Option B: Arabic Post (Egyptian/MSA Builder Voice - مصداقية، حماية الملكية الفكرية في ورشة، وجاهزية ITIDA)
```text
أي مبرمج أو كاتب سيناريو أو شركة بتبعت فكرة أو كود أو عقد لأول مرة بتواجه نفس المعضلة: يا ترفع الملف الأصلي على سيرفر طرف تالت، يا تعتمد على خدمات توثيق بطيئة (50-500 طلب/ثانية) أو أنظمة تقيلة (150-600 MB رام).

عشان كده بنينا «وثيقة» (Maqam Proof): محرك مفتوح المصدر بلغة Rust + WASM (`#![forbid(unsafe_code)]`) لإثبات الملكية الفكرية، والتوقيت الزمني الموثق، واتفاقيات عدم الإفصاح (Click-Wrap NDA)، بدون ما الملف الأصلي يخرج من جهاز صاحبه.

إزاي المنظومة بتشتغل:
1. خصوصية صفرية المعرفة (Zero-Knowledge): حساب البصمة المزدوجة (SHA-256 + BLAKE3) بيحصل محلياً في المتصفح بوحدة WASM مضغوطة لحجم 92.4 KB فقط (212.4 KB خام بعد wasm-opt -Oz، نزولاً من 748.8 KB خام / 200.9 KB مضغوط) أو عبر الـ CLI. السيرفر بيشوف بصمات التشفير فقط.
2. ثلاثي الإثبات القانوني والتقني:
- التحقق الكامل من شهادات التوقيت الزمني RFC 3161 بتوقيع متعدد Multi-SignerInfo CMS SignedData + X.509 (CAdES) بلغة Rust خالصة، جاهز لقانون التوقيع الإلكتروني المصري (ITIDA قانون 15 لسنة 2004) ومعيار eIDAS الأوروبي.
- تجميع كل ساعة في شجرة Merkle (RFC 6962) مع إثباتات الاتساق (Consistency Proofs) وتثبيتها عبر OpenTimestamps بتكلفة غاز $0، وسلسلة تدقيق تمنع التلاعب بأثر رجعي.
- اتفاقية NDA متبادلة موثقة بالتشفير بدون تخزين بيانات شخصية (Zero-PII).

أرقام حقيقية مقاسة على أرض الواقع (أسرع 11x-110x من خدمات TSA التجارية وأنظمة Trillian/Rekor، باجتياز 36 اختبار Rust و 4 اختبارات TS بنتيجة 8/8 PASS):
- سيرفر GCP المجاني `$0/شهر` (`e2-micro` بـ 953 MB رام وقرص 150 IOPS): 6,916 طلب ختم في الثانية (0.29 ثانية، صفر أخطاء، 46 ضعف سرعة القرص)، 126,049 بصمة مزدوجة/ث، بناء 10 آلاف ورقة Merkle في 13.82 مللي ثانية، وحجم ملف تنفيذي 5.9 MB.
- جهاز التطوير المحلي (12T NVMe): 23,697 طلب ختم في الثانية (0.08 ثانية، صفر أخطاء)، 1,020,365 بصمة مزدوجة/ث، و11.88 MB رام فقط في وضع السكون.
- سيرفر المؤسسات GCP `c3-highcpu-22` (22 معالج Sapphire Rapids بدعم AVX-512 وSHA-NI وقرص pd-ssd، بتجربة Spot تكلفتها ~$0.01): 55,944 طلب ختم في الثانية (0.04 ثانية، وسطي استجابة 9.38 مللي ثانية، صفر أخطاء)، 7,806,696 بصمة مزدوجة/ث (14.38 GB/s)، بناء 10k Merkle في 2.60 مللي ثانية (إثبات وتحقق في 10.43 ميكروثانية)، و344,071 تحقق Ed25519 جماعي في الثانية.

جرّب أداة التحقق الفورية من متصفحك بدون رفع أي ملفات، وتواصل لترخيص الشركات والبنوك عبر ahmed@maqam.dev (الروابط في أول كومنت).

#RustLang #الأمن_السيبراني #حماية_الملكية_الفكرية #تكنولوجيا_مصر #ITIDA #OpenSource
```

**First Comment (Arabic):**
```text
أداة التحقق المستقلة (Offline Verifier): https://csa7mdm.github.io/maqam-proof/
الكود المصدري على GitHub: https://github.com/csa7mdm/maqam-proof
تقرير الأداء والأرقام المقاسة: https://github.com/csa7mdm/maqam-proof/blob/main/docs/BENCHMARKS.md
لترخيص الشركات والبنوك (ahmed@maqam.dev): https://maqam.dev | منصة ورشة: https://warsha.maqam.dev
```

---

### 3.5 X / Twitter 4-Tweet Thread (Every Tweet Strictly <= 260 Effective Chars, `t.co = 23`)

**Tweet 1/4** *(Effective length: 239 chars, 1 URL = 23)*
```text
Built Maqam Proof in Rust + WASM (`#![forbid(unsafe_code)]`): prove IP & Click-Wrap NDAs without uploading raw files.

92.4 KB gzip WASM (212.4 KB raw), 5.9 MB Linux ELF, 6,916 RPS on $0/mo GCP e2-micro (0 errors).

https://github.com/csa7mdm/maqam-proof
```

**Tweet 2/4** *(Effective length: 241 chars, 0 URLs)*
```text
Local 12T NVMe: 23,697 RPS (0.08s), 1.02M dual hashes/s, 11.88 MB idle RAM.

GCP c3-highcpu-22 (~$0.01 Spot, AVX-512 + SHA-NI): 55,944 RPS (p50 9.38 ms, 0 errors), 7.81M hashes/s (14.38 GB/s), 2.60 ms 10k Merkle, 344k/s Ed25519 batch verify.
```

**Tweet 3/4** *(Effective length: 233 chars, 0 URLs)*
```text
11x-110x faster than commercial TSA APIs (50-500 RPS) and Trillian/Rekor clusters (1.5k-5k RPS, 150-600 MB RAM).

Includes RFC 6962 Consistency Proofs + Multi-SignerInfo CMS/X.509 (CAdES) ready for Egypt ITIDA Law 15/2004 & EU eIDAS.
```

**Tweet 4/4** *(Effective length: 216 chars, 2 URLs = 46)*
```text
36 Rust + 4 TS tests passing (8/8 suite). Zero-upload client hashing (SHA-256 + BLAKE3) with offline browser verification.

Live Verifier: https://csa7mdm.github.io/maqam-proof/
Enterprise (ahmed@maqam.dev): https://maqam.dev
```

---

## 4. Pre-Launch Credibility Checklist

Before flipping the launch switch on **`2026-12-21`**, verify these remaining release items:

| # | Release Item | Current Status / Finding | Action Before Publish | Priority |
|---|---|---|---|---|
| 1 | **License Alignment (`Cargo.toml` vs `LICENSE` / `README.md`)** | `Cargo.toml` vs `LICENSE` (`PolyForm Noncommercial 1.0.0`) must stay consistent across workspace manifests. | Verify `Cargo.toml` and `LICENSE`/`README.md` match cleanly before tagging `v0.1.0`. | **P0 (Blocker)** |
| 2 | **Public GitHub Push & Repo Metadata** | Ensure `https://github.com/csa7mdm/maqam-proof` is public with topics (`rust`, `wasm`, `rfc3161`, `blake3`, `opentimestamps`) and `v0.1.0` tag. | Push `main` + `v0.1.0` tag and verify live Pages URL `https://csa7mdm.github.io/maqam-proof/`. | **P0 (Blocker)** |
| 3 | **Linux CI & Reproducibility Check** | Benchmarks are now backed by live GCP `e2-micro` (`6,916 RPS`), Local 12T NVMe (`23,697 RPS`), and `c3-highcpu-22` (`55,944 RPS`) runs (`docs/BENCHMARKS.md`). | Confirm `.github/workflows/ci.yml` runs `node ops/verify.mjs` (`36` Rust + `4` TS tests, `8/8 PASS`) green on `ubuntu-latest`. | **P0 (Blocker)** |
| 4 | **`SECURITY.md` & Threat Model** | Document pinned CA verification (`Multi-SignerInfo CMS/X.509`), `Ed25519 -> ML-DSA-65` migration path, and disclosure contact (`ahmed@maqam.dev`). | Ensure root `SECURITY.md` is present and linked from `README.md`. | **P1** |
| 5 | **WASM & Offline Verifier Check** | `proof_wasm.wasm` is `92.4 KB` gzip (`212.4 KB` raw via `wasm-opt -Oz`), and `https://csa7mdm.github.io/maqam-proof/` serves the zero-CDN verifier. | Smoke-test drag-and-drop sample `.proof.json` receipt on the live GitHub Pages URL before posting. | **P1** |
