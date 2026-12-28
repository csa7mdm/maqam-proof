export interface DualDigest {
  sha256: string;
  blake3: string;
}

export interface ProofStep {
  side: 'left' | 'right';
  hash: string;
}

export interface MerkleProof {
  leaf_index: number;
  leaf_count: number;
  leaf_hash: string;
  path: ProofStep[];
  root: string;
}

export interface SignatureBundle {
  alg: 'ed25519' | 'ml-dsa-65';
  key_id: string;
  public_key_hex: string;
  signature_hex: string;
}

export interface ProofReceipt {
  schema_version: string;
  receipt_id: string;
  created_at_unix: number;
  digest: DualDigest;
  merkle?: MerkleProof;
  anchors?: Array<Record<string, unknown>>;
  timestamps?: Array<Record<string, unknown>>;
  provenance?: Array<Record<string, unknown>>;
  signature: SignatureBundle;
}

export interface NdaReceipt {
  schema_version: string;
  receipt_id: string;
  creator_hash: string;
  viewer_hash: string;
  artifact_digest: DualDigest;
  nda_hash: DualDigest;
  signed_at_unix: number;
  signature: SignatureBundle;
}

export type KeyTrust =
  | 'official_match'
  | 'trusted_custom_match'
  | 'key_id_forged'
  | 'unknown_key';

export type AnchorState =
  | 'signed'
  | 'waiting for public anchor'
  | 'calendar pending'
  | 'Bitcoin attestation present, not checked'
  | 'confirmed in Bitcoin';

export type TimestampStatus =
  | 'none'
  | 'not certificate-checked'
  | 'certificate-verified';

export interface VerifyVerdict {
  valid: boolean;
  intact: boolean;
  issued_by_maqam: boolean;
  issued_by_trusted_key: boolean;
  key_trust: KeyTrust;
  anchor_state: AnchorState;
  timestamp_status: TimestampStatus;
  claim_scope: string;
  receipt_id: string;
  error?: string;
}

export interface VerifyOptions {
  trustedKeys?: Record<string, string>;
}

export interface WasmBridge {
  WasmDigestHasher?: new () => {
    update(chunk: Uint8Array): void;
    finalize_json(): string;
  };
  hash_bytes_json(bytes: Uint8Array): string;
  verify_receipt_json?(
    receiptJson: string,
    expectedDigestJson?: string,
    trustedKeysJson?: string,
  ): string;
  verify_nda_receipt_json?(
    ndaJson: string,
    expectedArtifactJson?: string,
    expectedNdaText?: string,
  ): string;
  hash_nda_template_json?(rawTemplate: string): string;
  hash_party_id_wasm?(salt: string, rawPartyId: string): string;
}

export type BinaryInput = Uint8Array | ArrayBuffer | Blob;

export interface MaqamProofConfig {
  baseUrl: string;
  apiKey?: string;
  wasm?: WasmBridge;
  hasher?: (input: BinaryInput) => Promise<DualDigest>;
  trustedKeys?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface StampOptions {
  receiptId?: string;
}

export interface SignNdaInput {
  file: BinaryInput;
  ndaText: string;
  creatorHash: string;
  viewerHash: string;
  receiptId?: string;
}

export interface MaqamProofClient {
  hashFile(file: BinaryInput): Promise<DualDigest>;
  stampFile(file: BinaryInput, options?: StampOptions): Promise<{
    tenant_id: string;
    receipt: ProofReceipt;
    batch_root: string | null;
  }>;
  verifyReceipt(
    receipt: ProofReceipt,
    file?: BinaryInput,
    options?: VerifyOptions,
  ): Promise<VerifyVerdict>;
  signNda(input: SignNdaInput): Promise<{
    tenant_id: string;
    receipt: NdaReceipt;
  }>;
}

export const OFFICIAL_MAQAM_KEYS: Readonly<Record<string, string>>;
export function canonicalizeNdaText(raw: string): string;
export function hashPartyId(salt: string, rawPartyId: string): Promise<string>;
export function createMaqamProof(config: MaqamProofConfig): MaqamProofClient;
