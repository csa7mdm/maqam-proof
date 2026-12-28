# Maqam Proof (وثيقة): launch posts

> Corrected 2026-12-28 for version 0.1.1. Needs the founder's approval of this text before publishing. Slots live in `GLOBAL-PUBLISH-CALENDAR.json`.

## Rules for every post

- A receipt shows that **this exact content existed by a given time**. Never say it proves authorship, ownership or IP.
- Say "zero-upload", not "zero-knowledge". We send hashes; we do not use zero-knowledge proofs.
- Do not say "anchored in Bitcoin" or "confirmed". Say "submitted to OpenTimestamps calendars".
- Not certified by ITIDA or under eIDAS. Do not say "legal evidence", "bank-grade" or "ready for".
- Warsha does not use it yet. Do not call Warsha a customer.
- The speed test used a mock timestamp authority, so do not compare it with real authorities or other products.
- NDA receipts do not have issuer key pinning yet, so leave them out.

Numbers come from `docs/BENCHMARKS.md`.

---

## Hacker News

**Title:** `Show HN: Maqam Proof – timestamp receipts for files you never upload (Rust/WASM)`

**URL:** `https://github.com/csa7mdm/maqam-proof`

**First comment:**
```text
Hi HN. Maqam Proof makes receipts that show an exact file existed by a given time. The file is hashed on your machine (SHA-256 and BLAKE3) and only the hashes are sent.

The server signs a receipt with Ed25519, batches receipts into an hourly RFC 6962 Merkle tree and submits the root to OpenTimestamps calendars. It can also request an RFC 3161 token. The receipt is a JSON file you can check in an offline HTML page.

The mistake worth reading about: my first version checked the signature using the public key inside the receipt. The maths was correct and the result was useless, because anyone could sign a receipt with their own key and get "valid". Version 0.1.1 pins the issuer keys and reports two separate things: whether the receipt was changed, and whether we issued it.

What it does not do:
- It does not show who made the file or who owns it.
- It does not check Bitcoin block headers yet, so a Bitcoin attestation is labelled "present, not checked".
- It is not certified by any timestamp authority or regulator.

Speed: 2,000 concurrent stamp requests on disk-backed SQLite ran at 6,916 requests/s on a free GCP e2-micro and 55,944 on a 22-vCPU machine. That test uses a mock timestamp authority, so it measures our server, not a real authority.

Offline page: https://csa7mdm.github.io/maqam-proof/
Benchmarks: https://github.com/csa7mdm/maqam-proof/blob/main/docs/BENCHMARKS.md

I would most like people to attack the RFC 3161 parsing in crates/proof-tsa/src/cms_verify.rs and the key check in crates/proof-core/src/trust.rs.
```

---

## Reddit (r/rust)

**Title:** `Group commit took our SQLite stamp server from 1,995 to 23,697 req/s, and a signature check that verified nothing`

**Body:**
```markdown
I have been building Maqam Proof, a Rust workspace that issues timestamp receipts for files that are never uploaded. Two lessons from it.

**1. SQLite was not the slow part.** Every request opened its own write transaction. Tuning WAL and caching prepared statements took us from 1,995 to 8,046 requests/s on my machine. A writer thread that collects requests for 2 ms and commits them together took it to 23,697.

The same test (2,000 concurrent requests, 20 tenants, disk-backed WAL, mock timestamp authority):

- free GCP `e2-micro`: 6,916 requests/s
- my 12-thread machine: 23,697
- GCP `c3-highcpu-22`: 55,944

**2. A valid signature is not a trusted signature.** The verifier used the public key stored inside the receipt. A receipt signed by a stranger, carrying our key name, came back as valid. 0.1.1 compares the key with a pinned list and returns `intact` and `issued_by_maqam` separately.

The workspace has `#![forbid(unsafe_code)]`, RFC 6962 trees with consistency proofs, RFC 3161 CMS parsing in Rust, and a 92.4 KB gzip WASM build.

Limits: a receipt shows content existed by a time, not who made it. Bitcoin block headers are not checked yet.

Repo: https://github.com/csa7mdm/maqam-proof

    cargo run --release --example shark_tank -p proof-server

I would like a review of `crates/proof-server/src/writer.rs` and `crates/proof-core/src/trust.rs`.
```

---

## Dev.to

**Title:** `From 1,995 to 55,944 requests per second on SQLite, and the signature check that verified nothing`

**Tags:** `rust`, `sqlite`, `security`, `webassembly`

**Intro:**
```markdown
Suppose you want to show that a file existed on a certain day. Do you have to hand the file to someone else to do it?

You don't. You can hash it on your own machine, send only the hash, and get back a signed receipt. That is what Maqam Proof does. It shows that this exact content existed by a given time. It does not show who wrote it or who owns it, and I would be careful with any tool that says otherwise.

This article covers two things I got wrong while building it. The first was blaming SQLite for a problem in how our requests reached the disk. The second was worse: a signature check that passed every test and still accepted a receipt signed by a stranger.
```

**Outline:**
1. What a receipt contains, and what it cannot tell you.
2. 1,995 to 8,046 requests/s with WAL settings and cached statements.
3. 8,046 to 23,697 with one shared commit every 2 ms.
4. The same test on a free server (6,916) and a 22-vCPU one (55,944). The timestamp authority was a mock in all of them.
5. The signature bug: trusting the key inside the receipt, and pinning issuer keys.
6. Honest labels: `calendar pending`, `present, not checked`, `not certificate-checked`.
7. Limits, and how to run it.

---

## LinkedIn (English)

```text
My signature check passed every test, and it still accepted a receipt signed by a stranger.

I have been building Maqam Proof, an open-source tool that shows a file existed by a given time. The file never leaves your device. Only its hash is sent, and you get back a signed receipt you can check offline.

The bug was simple. The checker read the public key from inside the receipt, then used that key to verify the receipt. So anyone could sign one with their own key, write our name on it, and get "valid".

The new version compares the key with a fixed list, and answers two separate questions: was this receipt changed, and did we issue it?

I also changed the wording. A receipt shows that this exact content existed by a certain time. It does not show who made it or who owns it.

If you review security code, where else have you seen a check that trusts the thing it is checking?

#RustLang #OpenSource #Security
```

**First comment:**
```text
Code: https://github.com/csa7mdm/maqam-proof
Offline page: https://csa7mdm.github.io/maqam-proof/
```

---

## LinkedIn (Arabic)

```text
تخيل إن معاك إيصال، وعايز تتأكد إنه مش مزوّر. فتسأل الإيصال نفسه: إنت مزوّر؟ يقولك لأ. فتصدقه.

ده بالظبط اللي كان بيحصل في الكود بتاعي.

أنا شغال على «وثيقة»، أداة مفتوحة المصدر بتبيّن إن ملف معين كان موجود في تاريخ معين. الملف نفسه ما بيخرجش من جهازك. بتتبعت بصمته بس، وبيرجعلك إيصال موقّع تقدر تراجعه من غير إنترنت.

المشكلة إن أداة المراجعة كانت بتاخد المفتاح من جوه الإيصال، وتراجع الإيصال بيه. يعني أي حد يوقّع بمفتاحه ويكتب اسمنا، تطلعله «سليم». وكل الاختبارات كانت ناجحة.

النسخة الجديدة بتقارن المفتاح بقايمة ثابتة، وبترد على سؤالين منفصلين: الإيصال اتغيّر؟ وإحنا اللي طلّعناه؟

وصلّحت الكلام كمان. الإيصال بيقول إن المحتوى ده كان موجود في الوقت ده. ما بيقولش مين عمله ولا مين صاحبه.

شفت قبل كده نظام بيسأل المتهم عن براءته؟

#OpenSource #RustLang #أمن_المعلومات
```

**First comment:**
```text
الكود: https://github.com/csa7mdm/maqam-proof
صفحة المراجعة من غير إنترنت: https://csa7mdm.github.io/maqam-proof/
```

---

## X (4 posts)

**1/4**
```text
My signature check passed every test and still accepted a receipt signed by a stranger.

It read the public key from inside the receipt, then used that key to check the receipt.
```

**2/4**
```text
The tool is Maqam Proof. It shows a file existed by a given time without uploading the file. You send a hash and get back a signed receipt you can check offline.
```

**3/4**
```text
0.1.1 compares the key with a fixed list and answers two questions: was the receipt changed, and did we issue it?

It still can't tell you who made the file. No timestamp can.
```

**4/4**
```text
Written in Rust, Apache-2.0.

Code: https://github.com/csa7mdm/maqam-proof
Offline page: https://csa7mdm.github.io/maqam-proof/
```

---

## Threads

```text
You can show a file existed on a certain day without giving the file to anyone. Hash it on your own device, send only the hash, keep the signed receipt.

It won't show who made the file, and that part gets oversold a lot.

Would you trust a receipt like that, or would you want more?
```

**First reply:**
```text
Code (Apache-2.0): https://github.com/csa7mdm/maqam-proof
Offline page: https://csa7mdm.github.io/maqam-proof/
```

---

## Product Hunt (already live since 2026-12-28; edit by hand)

**Tagline:** `Show a file existed by a date, without uploading it`

**Description:**
```text
Hash a file on your own device and get a signed receipt showing that exact content existed by a given time. Only hashes are sent. Check receipts offline in any browser. Open source, in Rust and WASM. It does not prove who made or owns the file.
```
