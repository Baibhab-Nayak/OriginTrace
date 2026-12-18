import { apiBlob, apiFetch, apiUpload, type UploadProgress } from "./client";
import type {
  ChainResult,
  Envelope,
  HealthResponse,
  KeyInfo,
  KeyList,
  MyRecordsPage,
  RecordCheckResponse,
  RegisterRecordResponse,
  RegisterVersionResponse,
  TokenResponse,
  UserResponse,
  VerifyResponse,
} from "./types";

export interface EndpointOptions {
  signal?: AbortSignal;
  onProgress?: (progress: UploadProgress) => void;
}

export function health(options?: EndpointOptions): Promise<HealthResponse> {
  return apiFetch<HealthResponse>("/health", { signal: options?.signal });
}

export function register(
  email: string,
  password: string,
  options?: EndpointOptions
): Promise<UserResponse> {
  return apiFetch<UserResponse>("/auth/register", {
    method: "POST",
    json: { email, password },
    signal: options?.signal,
  });
}

export function login(
  email: string,
  password: string,
  options?: EndpointOptions
): Promise<TokenResponse> {
  return apiFetch<TokenResponse>("/auth/login", {
    method: "POST",
    json: { email, password },
    signal: options?.signal,
  });
}

export function logout(options?: EndpointOptions): Promise<void> {
  return apiFetch<void>("/auth/logout", {
    method: "POST",
    auth: true,
    signal: options?.signal,
  });
}

export function logoutAll(options?: EndpointOptions): Promise<void> {
  return apiFetch<void>("/auth/logout-all", {
    method: "POST",
    auth: true,
    signal: options?.signal,
  });
}

export function changePassword(
  currentPassword: string,
  newPassword: string,
  options?: EndpointOptions
): Promise<void> {
  return apiFetch<void>("/auth/password", {
    method: "POST",
    auth: true,
    json: {
      current_password: currentPassword,
      new_password: newPassword,
    },
    signal: options?.signal,
  });
}

export function me(
  signalOrOptions?: AbortSignal | EndpointOptions
): Promise<UserResponse> {
  const signal =
    signalOrOptions instanceof AbortSignal
      ? signalOrOptions
      : signalOrOptions?.signal;
  return apiFetch<UserResponse>("/auth/me", {
    auth: true,
    signal,
  });
}

export function registerRecord(
  formData: FormData,
  options?: EndpointOptions
): Promise<RegisterRecordResponse> {
  return apiUpload<RegisterRecordResponse>("/records", formData, {
    auth: true,
    signal: options?.signal,
    onProgress: options?.onProgress,
  });
}

export function registerVersion(
  recordId: string,
  formData: FormData,
  options?: EndpointOptions
): Promise<RegisterVersionResponse> {
  return apiUpload<RegisterVersionResponse>(
    `/records/${encodeURIComponent(recordId)}/versions`,
    formData,
    {
      auth: true,
      signal: options?.signal,
      onProgress: options?.onProgress,
    }
  );
}

export function getRecord(
  recordId: string,
  options?: EndpointOptions
): Promise<Envelope> {
  return apiFetch<Envelope>(`/records/${encodeURIComponent(recordId)}`, {
    auth: true,
    signal: options?.signal,
  });
}

export function getHistory(
  recordId: string,
  options?: EndpointOptions
): Promise<ChainResult> {
  return apiFetch<ChainResult>(
    `/records/${encodeURIComponent(recordId)}/history`,
    {
      auth: true,
      signal: options?.signal,
    }
  );
}

export function downloadHistoryBundle(
  recordId: string,
  options?: EndpointOptions
): Promise<Blob> {
  return apiBlob(`/records/${encodeURIComponent(recordId)}/bundle`, {
    auth: true,
    signal: options?.signal,
  });
}

export function listMyRecords(
  params: {
    limit?: number;
    offset?: number;
    q?: string;
    relationship?: string;
    signal?: AbortSignal;
  },
  options?: EndpointOptions
): Promise<MyRecordsPage> {
  const { limit = 20, offset = 0, q, relationship, signal } = params;
  const query = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (q && q.trim()) {
    query.set("q", q.trim());
  }
  if (relationship && relationship.trim()) {
    query.set("relationship", relationship.trim());
  }
  return apiFetch<MyRecordsPage>(`/me/records?${query.toString()}`, {
    auth: true,
    signal: options?.signal ?? signal,
  });
}

export function verifyFile(
  file: Blob,
  options?: EndpointOptions
): Promise<VerifyResponse> {
  const formData = new FormData();
  formData.append("file", file);
  return apiUpload<VerifyResponse>("/verify", formData, {
    signal: options?.signal,
    onProgress: options?.onProgress,
  });
}

export function verifyHash(
  fileSha256: string,
  options?: EndpointOptions
): Promise<VerifyResponse> {
  return apiFetch<VerifyResponse>("/verify/hash", {
    method: "POST",
    json: { file_sha256: fileSha256 },
    signal: options?.signal,
  });
}

export function verifyRecord(
  file: Blob,
  recordText: string,
  options?: EndpointOptions
): Promise<RecordCheckResponse> {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("record", recordText);
  return apiUpload<RecordCheckResponse>("/verify/record", formData, {
    signal: options?.signal,
    onProgress: options?.onProgress,
  });
}

export function getKey(
  keyId: string,
  options?: EndpointOptions
): Promise<KeyInfo> {
  return apiFetch<KeyInfo>(`/keys/${encodeURIComponent(keyId)}`, {
    signal: options?.signal,
  });
}

export function listKeys(options?: { signal?: AbortSignal }): Promise<KeyList> {
  return apiFetch<KeyList>("/keys", {
    signal: options?.signal,
  });
}
