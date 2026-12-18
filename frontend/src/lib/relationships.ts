export interface RelationshipOption {
  value: string;
  label: string;
}

export const RELATIONSHIPS: readonly RelationshipOption[] = [
  { value: "original", label: "Original" },
  { value: "edit", label: "Edited" },
  { value: "crop", label: "Cropped" },
  { value: "resize", label: "Resized" },
  { value: "composite", label: "Composite" },
  { value: "ai_edit", label: "AI-assisted edit" },
  { value: "other", label: "Other" },
] as const;

export const VERSION_RELATIONSHIPS: readonly RelationshipOption[] =
  RELATIONSHIPS.filter((rel) => rel.value !== "original");

const RELATIONSHIP_LABELS: Record<string, string> = Object.fromEntries(
  RELATIONSHIPS.map((rel) => [rel.value, rel.label])
);

export function relationshipLabel(value: string | null | undefined): string {
  if (!value) return "Unknown";
  return RELATIONSHIP_LABELS[value] ?? "Unknown";
}
