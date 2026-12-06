use proof_core::ProofReceipt;

/// Output language mode for printable legal evidence certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertLang {
    /// Arabic (`dir="rtl"`).
    Ar,
    /// English (`dir="ltr"`).
    En,
    /// Bilingual Arabic + English (`dir="rtl"` + `dir="ltr"` sections).
    Bilingual,
}

/// Escapes HTML special characters so untrusted inputs (e.g. brand names or IDs)
/// can never inject markup or script into generated certificates.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

struct EscapedCertFields {
    brand: String,
    receipt_id: String,
    schema: String,
    created: u64,
    alg: String,
    key_id: String,
    sha256: String,
    blake3: String,
    merkle_root: String,
    anchors_summary: Option<String>,
    tsa_summary: Option<String>,
    pub_key: String,
    sig_hex: String,
}

impl EscapedCertFields {
    fn from_receipt(receipt: &ProofReceipt, brand: &str) -> Self {
        let anchors_summary = if receipt.anchors.is_empty() {
            None
        } else {
            Some(
                receipt
                    .anchors
                    .iter()
                    .map(|a| escape_html(&a.provider))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        let tsa_summary = if receipt.timestamps.is_empty() {
            None
        } else {
            Some(
                receipt
                    .timestamps
                    .iter()
                    .map(|t| escape_html(&t.authority))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        Self {
            brand: escape_html(brand),
            receipt_id: escape_html(&receipt.receipt_id),
            schema: escape_html(&receipt.schema_version),
            created: receipt.created_at_unix,
            alg: escape_html(receipt.signature.alg.as_str()),
            key_id: escape_html(&receipt.signature.key_id),
            sha256: escape_html(&receipt.digest.sha256),
            blake3: escape_html(&receipt.digest.blake3),
            merkle_root: receipt
                .merkle
                .as_ref()
                .map_or_else(|| "—".to_owned(), |m| escape_html(&m.root)),
            anchors_summary,
            tsa_summary,
            pub_key: escape_html(&receipt.signature.public_key_hex),
            sig_hex: escape_html(&receipt.signature.signature_hex),
        }
    }
}

fn render_ar_section(f: &EscapedCertFields) -> String {
    format!(
        r#"<section class="panel" lang="ar" dir="rtl">
  <header class="hdr">
    <span class="badge">وثيقة إثبات ملكية رقمية — {brand}</span>
    <h1>شهادة إثبات إنشاء وبصمة زمنية تشفيرية</h1>
    <p class="sub">إيصال تحقق طويل الأمد (LTV) قابل للتحقق أوفلاين بالكامل دون رفع الملف الأصلي.</p>
  </header>
  <dl class="grid">
    <div><dt>معرّف الإيصال</dt><dd class="mono">{receipt_id}</dd></div>
    <div><dt>إصدار المخطط</dt><dd class="mono">{schema}</dd></div>
    <div><dt>الوقت القياسي (Unix UTC)</dt><dd class="mono">{created}</dd></div>
    <div><dt>خوارزمية التوقيع</dt><dd class="mono">{alg} ({key_id})</dd></div>
    <div><dt>بصمة SHA-256</dt><dd class="mono">{sha256}</dd></div>
    <div><dt>بصمة BLAKE3</dt><dd class="mono">{blake3}</dd></div>
    <div><dt>جذر ميركل (RFC 6962)</dt><dd class="mono">{merkle_root}</dd></div>
    <div><dt>مزودو التثبيت العام</dt><dd>{anchors}</dd></div>
    <div><dt>سلطات الختم الزمني (RFC 3161)</dt><dd>{tsa}</dd></div>
    <div><dt>المفتاح العام</dt><dd class="mono">{pub_key}</dd></div>
    <div><dt>التوقيع الرقمي</dt><dd class="mono">{sig_hex}</dd></div>
  </dl>
</section>"#,
        brand = f.brand,
        receipt_id = f.receipt_id,
        schema = f.schema,
        created = f.created,
        alg = f.alg,
        key_id = f.key_id,
        sha256 = f.sha256,
        blake3 = f.blake3,
        merkle_root = f.merkle_root,
        anchors = f.anchors_summary.as_deref().unwrap_or("لا يوجد"),
        tsa = f.tsa_summary.as_deref().unwrap_or("لا يوجد"),
        pub_key = f.pub_key,
        sig_hex = f.sig_hex,
    )
}

fn render_en_section(f: &EscapedCertFields) -> String {
    format!(
        r#"<section class="panel" lang="en" dir="ltr">
  <header class="hdr">
    <span class="badge">Cryptographic Proof of Creation — {brand}</span>
    <h1>Digital Authorship &amp; Timestamp Evidence Certificate</h1>
    <p class="sub">Self-contained Long-Term Validation (LTV) receipt verifiable offline without exposing raw IP.</p>
  </header>
  <dl class="grid">
    <div><dt>Receipt ID</dt><dd class="mono">{receipt_id}</dd></div>
    <div><dt>Schema Version</dt><dd class="mono">{schema}</dd></div>
    <div><dt>Timestamp (Unix UTC)</dt><dd class="mono">{created}</dd></div>
    <div><dt>Signature Algorithm</dt><dd class="mono">{alg} ({key_id})</dd></div>
    <div><dt>SHA-256 Digest</dt><dd class="mono">{sha256}</dd></div>
    <div><dt>BLAKE3 Digest</dt><dd class="mono">{blake3}</dd></div>
    <div><dt>RFC 6962 Merkle Root</dt><dd class="mono">{merkle_root}</dd></div>
    <div><dt>Public Anchors</dt><dd>{anchors}</dd></div>
    <div><dt>RFC 3161 Timestamps</dt><dd>{tsa}</dd></div>
    <div><dt>Public Key</dt><dd class="mono">{pub_key}</dd></div>
    <div><dt>Digital Signature</dt><dd class="mono">{sig_hex}</dd></div>
  </dl>
</section>"#,
        brand = f.brand,
        receipt_id = f.receipt_id,
        schema = f.schema,
        created = f.created,
        alg = f.alg,
        key_id = f.key_id,
        sha256 = f.sha256,
        blake3 = f.blake3,
        merkle_root = f.merkle_root,
        anchors = f.anchors_summary.as_deref().unwrap_or("None"),
        tsa = f.tsa_summary.as_deref().unwrap_or("None"),
        pub_key = f.pub_key,
        sig_hex = f.sig_hex,
    )
}

/// Renders a standalone, offline-printable, white-label legal evidence certificate HTML
/// using logical CSS properties only (no external fonts, CDNs, or scripts).
#[must_use]
pub fn render_certificate_html(receipt: &ProofReceipt, brand: &str, lang: CertLang) -> String {
    let fields = EscapedCertFields::from_receipt(receipt, brand);
    let (html_lang, html_dir) = match lang {
        CertLang::Ar | CertLang::Bilingual => ("ar", "rtl"),
        CertLang::En => ("en", "ltr"),
    };

    let mut sections = String::new();
    if matches!(lang, CertLang::Ar | CertLang::Bilingual) {
        sections.push_str(&render_ar_section(&fields));
    }
    if matches!(lang, CertLang::En | CertLang::Bilingual) {
        sections.push_str(&render_en_section(&fields));
    }

    format!(
        r#"<!doctype html>
<html lang="{html_lang}" dir="{html_dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{brand} — {receipt_id}</title>
<style>
  :root {{ --bg:#faf8f5; --card:#ffffff; --ink:#1c1917; --muted:#57534e; --line:#e7e5e4; --accent:#0f766e; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding-block:2rem; padding-inline:1rem; background:var(--bg); color:var(--ink); font-family:system-ui,-apple-system,"Segoe UI",sans-serif; line-height:1.5; }}
  main {{ max-inline-size:56rem; margin-inline:auto; display:grid; gap:1.5rem; }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding-block:1.5rem; padding-inline:1.75rem; text-align:start; }}
  .badge {{ display:inline-block; font-size:0.8rem; font-weight:600; color:var(--accent); border:1px solid var(--accent); border-radius:999px; padding-block:0.15rem; padding-inline:0.75rem; }}
  h1 {{ font-size:1.35rem; margin-block:0.65rem 0.25rem; }}
  .sub {{ color:var(--muted); margin-block:0 1.25rem; font-size:0.92rem; }}
  .grid {{ display:grid; gap:0.75rem; margin:0; }}
  .grid > div {{ border-block-start:1px solid var(--line); padding-block-start:0.55rem; }}
  dt {{ font-size:0.78rem; color:var(--muted); font-weight:600; }}
  dd {{ margin-inline:0; margin-block-start:0.15rem; overflow-wrap:anywhere; font-size:0.9rem; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:0.82rem; direction:ltr; unicode-bidi:embed; text-align:start; }}
  @media print {{ body {{ background:#fff; padding:0; }} .panel {{ break-inside:avoid; border-color:#ccc; }} }}
</style>
</head>
<body>
<main>
{sections}
</main>
</body>
</html>
"#,
        brand = fields.brand,
        receipt_id = fields.receipt_id,
    )
}
