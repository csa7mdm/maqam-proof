use std::fs;
use std::path::PathBuf;
use std::process::Command;

use proof_nda::{hash_party_id, NdaReceipt};

fn mproof_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mproof")
}

fn temp_test_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("maqam-proof-cli-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("creates temp test dir");
    dir
}

#[test]
fn cli_hash_stamp_verify_and_cert_html() {
    let dir = temp_test_dir("stamp-cert");
    let artifact = dir.join("screenplay.txt");
    let receipt = dir.join("screenplay.mproof.json");
    let cert_html = dir.join("certificate.html");

    fs::write(&artifact, b"Episode 1: The Cairo Signal - Draft 0").expect("writes artifact");
    let fixed_seed_hex = "42".repeat(32);

    // 1. mproof hash
    let hash_out = Command::new(mproof_bin())
        .args(["hash", artifact.to_str().expect("utf8 path")])
        .output()
        .expect("runs mproof hash");
    assert!(hash_out.status.success());
    let hash_stdout = String::from_utf8(hash_out.stdout).expect("utf8 stdout");
    assert!(hash_stdout.contains("\"sha256\""));
    assert!(hash_stdout.contains("\"blake3\""));

    // 2. mproof stamp (with mock TSA + mock OTS + deterministic key via env)
    let stamp_out = Command::new(mproof_bin())
        .env("MPROOF_SIGNING_KEY_HEX", &fixed_seed_hex)
        .args([
            "stamp",
            artifact.to_str().expect("utf8 path"),
            "--out",
            receipt.to_str().expect("utf8 path"),
            "--tsa",
            "mock",
            "--ots",
            "mock",
            "--timestamp",
            "1765020000",
        ])
        .output()
        .expect("runs mproof stamp");
    assert!(stamp_out.status.success());

    // 3. mproof verify (valid file)
    let verify_ok = Command::new(mproof_bin())
        .args([
            "verify",
            receipt.to_str().expect("utf8 path"),
            "--file",
            artifact.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("runs mproof verify");
    assert!(verify_ok.status.success());
    assert!(String::from_utf8_lossy(&verify_ok.stdout).contains("VERIFIED:"));

    // 4. mproof verify (tampered file must fail non-zero)
    let tampered = dir.join("tampered.txt");
    fs::write(&tampered, b"Episode 1: The Cairo Signal - TAMPERED").expect("writes tampered");
    let verify_fail = Command::new(mproof_bin())
        .args([
            "verify",
            receipt.to_str().expect("utf8 path"),
            "--file",
            tampered.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("runs mproof verify tampered");
    assert!(!verify_fail.status.success());

    // 5. mproof cert-html (bilingual AR/EN + XSS escaping check)
    let cert_out = Command::new(mproof_bin())
        .args([
            "cert-html",
            receipt.to_str().expect("utf8 path"),
            "--out",
            cert_html.to_str().expect("utf8 path"),
            "--lang",
            "bilingual",
            "--brand",
            "Warsha <script>alert(1)</script>",
        ])
        .output()
        .expect("runs mproof cert-html");
    assert!(cert_out.status.success());

    let html = fs::read_to_string(&cert_html).expect("reads cert html");
    assert!(html.contains("dir=\"rtl\""));
    assert!(html.contains("dir=\"ltr\""));
    assert!(html.contains("شهادة إثبات إنشاء وبصمة زمنية تشفيرية"));
    assert!(html.contains("Digital Authorship &amp; Timestamp Evidence Certificate"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_nda_sign_verifies_offline() {
    let dir = temp_test_dir("nda");
    let artifact = dir.join("pitch-deck.pdf");
    let nda_template = dir.join("nda.txt");
    let nda_receipt = dir.join("pitch.mproof-nda.json");

    fs::write(&artifact, b"Confidential Pitch Deck v2").expect("writes artifact");
    fs::write(&nda_template, b"Mutual NDA v1\nConfidentiality applies.").expect("writes nda");

    let creator_h = hash_party_id("warsha-salt", "creator-1");
    let viewer_h = hash_party_id("warsha-salt", "viewer-9");
    let nda_out = Command::new(mproof_bin())
        .env("MPROOF_SIGNING_KEY_HEX", "42".repeat(32))
        .args([
            "nda-sign",
            "--file",
            artifact.to_str().expect("utf8 path"),
            "--nda",
            nda_template.to_str().expect("utf8 path"),
            "--creator-hash",
            &creator_h,
            "--viewer-hash",
            &viewer_h,
            "--out",
            nda_receipt.to_str().expect("utf8 path"),
            "--timestamp",
            "1765020001",
        ])
        .output()
        .expect("runs mproof nda-sign");
    assert!(nda_out.status.success());

    let parsed_nda =
        NdaReceipt::from_json(&fs::read_to_string(&nda_receipt).expect("reads nda receipt"))
            .expect("parses nda receipt");
    parsed_nda
        .verify_offline(None, Some("Mutual NDA v1\nConfidentiality applies."))
        .expect("NDA receipt verifies offline");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_cert_html_ar_localizes_empty_anchors_and_tsa() {
    let dir = temp_test_dir("ar-empty");
    let artifact = dir.join("doc.txt");
    let receipt = dir.join("doc.mproof.json");
    let cert_ar = dir.join("cert-ar.html");

    fs::write(&artifact, b"Arabic certificate empty-state test").expect("writes artifact");

    let stamp_out = Command::new(mproof_bin())
        .env("MPROOF_SIGNING_KEY_HEX", "42".repeat(32))
        .args([
            "stamp",
            artifact.to_str().expect("utf8 path"),
            "--out",
            receipt.to_str().expect("utf8 path"),
            "--timestamp",
            "1765020002",
        ])
        .output()
        .expect("runs mproof stamp");
    assert!(stamp_out.status.success());

    let cert_out = Command::new(mproof_bin())
        .args([
            "cert-html",
            receipt.to_str().expect("utf8 path"),
            "--out",
            cert_ar.to_str().expect("utf8 path"),
            "--lang",
            "ar",
        ])
        .output()
        .expect("runs mproof cert-html --lang ar");
    assert!(cert_out.status.success());

    let html = fs::read_to_string(&cert_ar).expect("reads ar cert");
    assert!(html.contains("dir=\"rtl\""));
    assert!(html.contains("لا يوجد"));
    assert!(!html.contains(">None<"));

    let _ = fs::remove_dir_all(&dir);
}
