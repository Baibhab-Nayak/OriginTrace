export type Outcome = "exact_match" | "no_match" | "insufficient_provenance";
export type OutcomeTone = "match" | "neutral" | "caution";

export interface OutcomeDescription {
  label: string;
  tone: OutcomeTone;
  headline: string;
  summary: string;
  proves: string[];
  doesNotProve: string[];
}

export const LIMITATIONS: string[] = [
  "An exact match means the file is identical to one that was registered. It does not confirm the content is true or authentic.",
  "No match does not mean a file is fake. It may simply never have been registered.",
  "Version relationships are declared by whoever registered them. OriginTrace does not detect edits that were never registered.",
];

export function describeOutcome(outcome: Outcome): OutcomeDescription {
  switch (outcome) {
    case "exact_match":
      return {
        label: "Exact match found",
        tone: "match",
        headline: "File matches a registered record",
        summary:
          "This file is identical to one registered on this server. It has not changed since registration.",
        proves: [
          "The file's SHA-256 fingerprint matches the registered record.",
          "The record's signature is valid under a key registered on this server.",
        ],
        doesNotProve: [
          "It does not confirm the content is true or authentic.",
          "It does not verify the real-world identity of the registrant.",
        ],
      };
    case "no_match":
      return {
        label: "No exact match",
        tone: "neutral",
        headline: "No matching record found",
        summary: "No registered record matches this file.",
        proves: [
          "No active or retired record on this server has this exact SHA-256 fingerprint.",
        ],
        doesNotProve: [
          "It does not mean the file is fake. It may simply never have been registered.",
          "A re-saved or re-compressed copy will also have a different fingerprint.",
        ],
      };
    case "insufficient_provenance":
      return {
        label: "Insufficient provenance",
        tone: "caution",
        headline: "Provenance cannot be trusted",
        summary:
          "There is not enough trustworthy evidence to establish this file's history.",
        proves: [
          "A record or envelope was found, but one or more cryptographic checks failed.",
        ],
        doesNotProve: [
          "It does not mean the file is fake or genuine.",
        ],
      };
  }
}
