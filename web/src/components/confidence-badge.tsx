import { CONFIDENCE_LABEL } from "@/lib/severity";

/**
 * The level alone ("High") under the Confidence header, which names what it is; a screen
 * reader, which may meet the cell without the header, still hears "High confidence".
 */
export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const label = CONFIDENCE_LABEL[confidence] ?? confidence;
  return (
    <span className="text-muted-foreground text-xs">
      {label}
      <span className="sr-only"> confidence</span>
    </span>
  );
}
