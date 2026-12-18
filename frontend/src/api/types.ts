import type { Outcome } from "../lib/outcomes";

export interface ErrorField {
  field: string;
  problem: string;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    fields?: ErrorField[];
  };
}

export interface HealthResponse {
  status: string;
  version: string;
}

export interface UserResponse {
  id: number;
  email: string;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: "bearer";
  expires_at: string;
}

export interface ImageMetadata {
  format: string;
  mime_type: string;
  width: number;
  height: number;
  mode: string;
  file_size: number;
  has_exif: boolean;
  has_gps: boolean;
  exif: Record<string, unknown>;
}

export interface ProvenanceRecord {
  schema_version: number;
  record_id: string;
  file_sha256: string;
  file_size: number;
  mime_type: string;
  registered_at: string;
  registered_by: string;
  metadata: ImageMetadata;
  relationship: string;
  parent_record_id: string | null;
  parent_record_hash: string | null;
  declared_note: string | null;
}

export interface Envelope {
  record: ProvenanceRecord;
  record_hash: string;
  signature: string;
  public_key_id: string;
}

export interface RegisterRecordResponse {
  record_id: string;
  file_sha256: string;
  key_id: string;
  envelope: Envelope;
}

export interface RegisterVersionResponse {
  record_id: string;
  file_sha256: string;
  key_id: string;
  parent_record_id: string;
  relationship: string;
  envelope: Envelope;
}

export interface RecordSummary {
  record_id: string;
  file_sha256: string;
  relationship: string;
  registered_by: string;
  registered_at: string;
  parent_record_id: string | null;
  mime_type: string;
  created_at: string;
}

export interface MyRecordsPage {
  total: number;
  limit: number;
  offset: number;
  items: RecordSummary[];
}

export interface VerificationResult {
  outcome: Outcome;
  file_hash_matches: boolean;
  signature_valid: boolean;
  record_hash_valid: boolean;
  chain_valid: boolean | null;
  record_id: string | null;
  messages: string[];
}

export interface ChainLink {
  position: number;
  record_id: string | null;
  relationship: string | null;
  registered_at: string | null;
  registered_by: string | null;
  file_sha256: string | null;
  record_hash_valid: boolean;
  signature_valid: boolean;
  chain_link_valid: boolean;
  trusted: boolean;
}

export interface ChainResult {
  chain_valid: boolean;
  length: number;
  root_record_id: string | null;
  head_record_id: string | null;
  links: ChainLink[];
  messages: string[];
}

export interface VerifyMatch {
  record_id: string | null;
  registered_by: string | null;
  registered_at: string | null;
  key_status: string | null;
  result: VerificationResult;
  history: ChainResult | null;
}

export interface VerifyResponse {
  outcome: Outcome;
  file_sha256: string;
  matches: VerifyMatch[];
  messages: string[];
  limitations: string[];
}

export interface VerifyRecordResponse {
  outcome: Outcome;
  file_sha256: string;
  key_status: "active" | "retired" | null;
  result: VerificationResult;
  messages: string[];
  limitations: string[];
}

export type RecordCheckResponse = VerifyRecordResponse;

export interface KeySummary {
  key_id: string;
  algorithm: string;
  status: "active" | "retired";
  created_at: string;
}

export interface KeyList {
  keys: KeySummary[];
}

export interface KeyInfo {
  key_id: string;
  algorithm: string;
  status: string;
  public_key_pem: string;
  created_at: string;
}
