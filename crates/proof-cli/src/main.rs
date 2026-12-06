#![forbid(unsafe_code)]

//! `mproof` — Developer and enterprise CLI for **Maqam Proof (وثيقة)**.

mod cert;

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use proof_core::{
    AnchorProvider, DigestHasher, DualDigest, Ed25519Signer, MerkleTree, ProofError, ProofReceipt,
    ReceiptDraft, TimestampAuthority,
};
use proof_nda::{hash_nda_template, NdaDraft, NdaReceipt};
use proof_ots::{verify_ots_anchor, MockOtsProvider, OtsCalendarClient};
use proof_tsa::{verify_timestamp_token, HttpTsaClient, MockTsa};
use zeroize::Zeroize;

use crate::cert::{render_certificate_html, CertLang};

const STREAM_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "mproof",
    version,
    about = "Maqam Proof (وثيقة) — Zero-Knowledge Proof-of-Creation, Timestamping & Legal Evidence CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TsaMode {
    None,
    Mock,
    Freetsa,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OtsMode {
    None,
    Mock,
    Calendar,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LangArg {
    Ar,
    En,
    Bilingual,
}

#[derive(Debug, Args)]
struct StampArgs {
    /// Path to the artifact file.
    file: PathBuf,
    /// Destination path for the signed .mproof.json receipt.
    #[arg(long, short = 'o')]
    out: PathBuf,
    /// Optional opaque receipt identifier (defaults to deterministic digest prefix).
    #[arg(long)]
    receipt_id: Option<String>,
    /// Opaque signing key identifier (zero PII).
    #[arg(long, default_value = "mproof-local-v1")]
    key_id: String,
    /// Path to a file containing a 64-char hex Ed25519 32-byte seed (or use `MPROOF_SIGNING_KEY_HEX`).
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// RFC 3161 Timestamp Authority mode.
    #[arg(long, value_enum, default_value_t = TsaMode::None)]
    tsa: TsaMode,
    /// `OpenTimestamps` anchoring mode.
    #[arg(long, value_enum, default_value_t = OtsMode::None)]
    ots: OtsMode,
    /// Optional explicit Unix timestamp (UTC seconds) for deterministic runs.
    #[arg(long)]
    timestamp: Option<u64>,
}

#[derive(Debug, Args)]
struct NdaSignArgs {
    /// Path to the protected artifact file.
    #[arg(long)]
    file: PathBuf,
    /// Path to the NDA template text file.
    #[arg(long)]
    nda: PathBuf,
    /// Salted 64-char hex hash of the disclosing creator (zero PII).
    #[arg(long)]
    creator_hash: String,
    /// Salted 64-char hex hash of the accepting viewer (zero PII).
    #[arg(long)]
    viewer_hash: String,
    /// Destination path for the signed .mproof-nda.json receipt.
    #[arg(long, short = 'o')]
    out: PathBuf,
    /// Optional opaque receipt identifier.
    #[arg(long)]
    receipt_id: Option<String>,
    /// Opaque signing key identifier.
    #[arg(long, default_value = "mproof-nda-v1")]
    key_id: String,
    /// Path to a file containing a 64-char hex Ed25519 32-byte seed (or use `MPROOF_SIGNING_KEY_HEX`).
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Optional explicit Unix timestamp (UTC seconds).
    #[arg(long)]
    timestamp: Option<u64>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Compute zero-knowledge SHA-256 + BLAKE3 dual digest for a local file.
    Hash {
        /// Path to the artifact file to hash locally.
        file: PathBuf,
    },
    /// Stamp a local file into a self-contained LTV .mproof.json receipt.
    Stamp(StampArgs),
    /// Verify a .mproof.json receipt offline (and optionally cross-check the original file).
    Verify {
        /// Path to the .mproof.json receipt.
        receipt: PathBuf,
        /// Optional original artifact file to re-hash and compare against the receipt.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Issue a signed Click-Wrap Mutual NDA acceptance receipt.
    NdaSign(NdaSignArgs),
    /// Render a standalone printable white-label AR/EN HTML evidence certificate.
    CertHtml {
        /// Path to the .mproof.json receipt.
        receipt: PathBuf,
        /// Destination path for the HTML certificate.
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Certificate language mode.
        #[arg(long, value_enum, default_value_t = LangArg::Bilingual)]
        lang: LangArg,
        /// White-label brand name displayed in the certificate header.
        #[arg(long, default_value = "Maqam Proof (وثيقة)")]
        brand: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Hash { file } => {
            let digest = hash_file(&file)?;
            let json = serde_json::to_string_pretty(&digest).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
        Commands::Stamp(args) => cmd_stamp(args),
        Commands::Verify { receipt, file } => cmd_verify(&receipt, file.as_deref()),
        Commands::NdaSign(args) => cmd_nda_sign(args),
        Commands::CertHtml {
            receipt,
            out,
            lang,
            brand,
        } => cmd_cert_html(&receipt, &out, lang, &brand),
    }
}

fn cmd_stamp(args: StampArgs) -> Result<(), String> {
    let digest = hash_file(&args.file)?;
    let now = args.timestamp.unwrap_or_else(current_unix_secs);
    let leaf_bytes = digest.canonical_leaf_bytes().map_err(|e| e.to_string())?;
    let tree = MerkleTree::from_leaves(&[leaf_bytes]).map_err(|e| e.to_string())?;
    let merkle_proof = tree.prove(0).map_err(|e| e.to_string())?;

    let mut timestamps = Vec::new();
    let sha256_raw = digest.sha256_bytes().map_err(|e| e.to_string())?;
    match args.tsa {
        TsaMode::None => {}
        TsaMode::Mock => {
            timestamps.push(
                MockTsa::new(now)
                    .stamp_sha256(&sha256_raw)
                    .map_err(|e| e.to_string())?,
            );
        }
        TsaMode::Freetsa => {
            timestamps.push(
                HttpTsaClient::freetsa()
                    .stamp_sha256(&sha256_raw)
                    .map_err(|e| e.to_string())?,
            );
        }
    }

    let mut anchors = Vec::new();
    let merkle_root = tree.root();
    match args.ots {
        OtsMode::None => {}
        OtsMode::Mock => {
            anchors.push(
                MockOtsProvider::new(now)
                    .anchor_root(&merkle_root)
                    .map_err(|e| e.to_string())?,
            );
        }
        OtsMode::Calendar => {
            anchors.push(
                OtsCalendarClient::default()
                    .anchor_root(&merkle_root)
                    .map_err(|e| e.to_string())?,
            );
        }
    }

    let signer = load_signer(&args.key_id, args.key_file.as_deref())?;
    let id = args
        .receipt_id
        .unwrap_or_else(|| format!("rcpt_{}", &digest.sha256[..16]));
    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: id,
            created_at_unix: now,
            digest,
            merkle: Some(merkle_proof),
            anchors,
            timestamps,
            provenance: Vec::new(),
        },
        &signer,
    )
    .map_err(|e| e.to_string())?;

    let json = receipt.to_canonical_json().map_err(|e| e.to_string())?;
    fs::write(&args.out, json)
        .map_err(|e| format!("failed to write {}: {e}", args.out.display()))?;
    println!("stamped: {}", args.out.display());
    Ok(())
}

fn cmd_verify(receipt_path: &Path, file: Option<&Path>) -> Result<(), String> {
    let raw = fs::read_to_string(receipt_path)
        .map_err(|e| format!("failed to read {}: {e}", receipt_path.display()))?;
    let parsed = ProofReceipt::from_json(&raw).map_err(|e| e.to_string())?;
    let expected_digest = match file {
        Some(path) => Some(hash_file(path)?),
        None => None,
    };

    parsed
        .verify_offline(expected_digest.as_ref())
        .map_err(|e| e.to_string())?;

    let sha256_raw = parsed.digest.sha256_bytes().map_err(|e| e.to_string())?;
    for token in &parsed.timestamps {
        verify_timestamp_token(&sha256_raw, token).map_err(|e| e.to_string())?;
    }

    if let Some(ref merkle) = parsed.merkle {
        let root_bytes = decode_32(&merkle.root).map_err(|e| e.to_string())?;
        for anchor in &parsed.anchors {
            if anchor.provider.starts_with("opentimestamps") {
                let _ = verify_ots_anchor(&root_bytes, anchor).map_err(|e| e.to_string())?;
            }
        }
    }

    println!("VERIFIED: {}", parsed.receipt_id);
    Ok(())
}

fn cmd_nda_sign(args: NdaSignArgs) -> Result<(), String> {
    let artifact_digest = hash_file(&args.file)?;
    let nda_text = fs::read_to_string(&args.nda)
        .map_err(|e| format!("failed to read {}: {e}", args.nda.display()))?;
    let nda_hash = hash_nda_template(&nda_text);
    let now = args.timestamp.unwrap_or_else(current_unix_secs);
    let signer = load_signer(&args.key_id, args.key_file.as_deref())?;
    let id = args
        .receipt_id
        .unwrap_or_else(|| format!("nda_{}", &artifact_digest.sha256[..16]));

    let receipt = NdaReceipt::issue(
        NdaDraft {
            receipt_id: id,
            creator_hash: args.creator_hash,
            viewer_hash: args.viewer_hash,
            artifact_digest,
            nda_hash,
            signed_at_unix: now,
        },
        &signer,
    )
    .map_err(|e| e.to_string())?;

    let json = receipt.to_canonical_json().map_err(|e| e.to_string())?;
    fs::write(&args.out, json)
        .map_err(|e| format!("failed to write {}: {e}", args.out.display()))?;
    println!("nda-signed: {}", args.out.display());
    Ok(())
}

fn cmd_cert_html(receipt: &Path, out: &Path, lang: LangArg, brand: &str) -> Result<(), String> {
    let raw = fs::read_to_string(receipt)
        .map_err(|e| format!("failed to read {}: {e}", receipt.display()))?;
    let parsed = ProofReceipt::from_json(&raw).map_err(|e| e.to_string())?;
    parsed.verify_offline(None).map_err(|e| e.to_string())?;

    let cert_lang = match lang {
        LangArg::Ar => CertLang::Ar,
        LangArg::En => CertLang::En,
        LangArg::Bilingual => CertLang::Bilingual,
    };
    let html = render_certificate_html(&parsed, brand, cert_lang);
    fs::write(out, html).map_err(|e| format!("failed to write {}: {e}", out.display()))?;
    println!("certificate: {}", out.display());
    Ok(())
}

fn hash_file(path: &Path) -> Result<DualDigest, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = DigestHasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn load_signer(key_id: &str, key_file: Option<&Path>) -> Result<Ed25519Signer, String> {
    let hex_seed = if let Some(path) = key_file {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read key file {}: {e}", path.display()))?;
        Some(content.trim().to_owned())
    } else {
        std::env::var("MPROOF_SIGNING_KEY_HEX")
            .ok()
            .map(|s| s.trim().to_owned())
    };

    if let Some(mut seed_hex) = hex_seed {
        let decoded = hex::decode(&seed_hex);
        seed_hex.zeroize();
        let bytes = decoded.map_err(|_| "signing key seed must be 64-char hex".to_owned())?;
        let mut seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "signing key seed must be exactly 32 bytes (64 hex chars)".to_owned())?;
        Ok(Ed25519Signer::from_seed_bytes(key_id, &mut seed))
    } else {
        Ok(Ed25519Signer::generate(key_id))
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn decode_32(input: &str) -> Result<[u8; 32], ProofError> {
    let bytes = hex::decode(input).map_err(|_| ProofError::InvalidHexLength {
        field: "merkle.root",
        expected_bytes: 32,
    })?;
    bytes.try_into().map_err(|_| ProofError::InvalidHexLength {
        field: "merkle.root",
        expected_bytes: 32,
    })
}
