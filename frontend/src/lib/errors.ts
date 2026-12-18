import { ApiError } from "../api/client";
import type { ErrorField } from "../api/types";
import { HashError } from "./hash";

export interface DescribedError {
  message: string;
  fields?: ErrorField[];
}

export function describeApiError(error: unknown): DescribedError | null {
  if (
    (error instanceof Error || error instanceof DOMException) &&
    error.name === "AbortError"
  ) {
    return null;
  }

  if (error instanceof HashError) {
    return { message: error.message };
  }

  if (error instanceof ApiError) {
    switch (error.code) {
      case "rate_limited":
        return {
          message: error.retryAfterSeconds
            ? `Too many requests. Try again in ${error.retryAfterSeconds} seconds.`
            : "Too many requests. Try again in a little while.",
        };
      case "payload_too_large":
        return { message: "This file is larger than the server allows." };
      case "unsupported_media_type":
        return { message: "Only JPEG, PNG and WebP images can be registered." };
      case "duplicate_record":
        return {
          message: "You have already registered a file with identical contents.",
        };
      case "version_conflict":
        return {
          message:
            "This record's history could not be extended. Its recorded history may have failed verification.",
        };
      case "not_found":
        return { message: "Record not found." };
      case "signing_unavailable":
        return {
          message:
            "The server's signing key is not available. Try again later or contact the administrator.",
        };
      case "validation_error":
        return {
          message: "Check the highlighted fields.",
          fields: error.fields,
        };
      case "network_error":
      case "timeout":
      case "bad_response":
        return { message: error.message };
      default:
        return { message: "Something went wrong. Try again." };
    }
  }

  return { message: "Something went wrong. Try again." };
}
