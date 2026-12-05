/**
 * The findings table for a scan (RF-22..RF-24): one expandable row per finding, showing
 * severity, confidence, location, description, remediation, evidence, and CWE links. Every value
 * that came from the scanned site goes through `display`, so a bidirectional override or a
 * zero-width character shows as an escape instead of changing what the text reads as.
 */
"use client";

import { ChevronRight } from "lucide-react";
import { Fragment, useState } from "react";

import { ConfidenceBadge } from "@/components/confidence-badge";
import { SeverityBadge } from "@/components/severity-badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cweUrl } from "@/lib/format";
import { isHttpUrl } from "@/lib/links";
import { display } from "@/lib/text";
import { cn } from "@/lib/utils";
import type { FindingOut, LocationOut } from "@/lib/api";

function locationText(location: LocationOut): string {
  const qualifier = location.param
    ? `param ${location.param}`
    : location.header
      ? `header ${location.header}`
      : location.cookie
        ? `cookie ${location.cookie}`
        : null;
  const text = qualifier ? `${location.url} · ${qualifier}` : location.url;
  return display(text);
}

/**
 * Findings in the exact order the API returns them — the UI never re-sorts (RNF-01).
 * A row expands to its full detail (RF-22).
 */
export function FindingsTable({ findings }: { findings: FindingOut[] }) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  function toggle(key: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  return (
    <Table label="Findings" containerClassName="@container rounded-md border">
      <TableHeader>
        <TableRow>
          <TableHead className="w-8">
            <span className="sr-only">Expand</span>
          </TableHead>
          <TableHead>Severity</TableHead>
          <TableHead>Title</TableHead>
          <TableHead>Check</TableHead>
          <TableHead>Location</TableHead>
          <TableHead>Confidence</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {findings.map((finding) => {
          const key = finding.fingerprint;
          const isOpen = expanded.has(key);
          const location = locationText(finding.location);
          const title = display(finding.title);
          const detailId = `finding-detail-${key}`;
          return (
            <Fragment key={key}>
              <TableRow>
                <TableCell>
                  {/* The padding grows the touch target from 16 to 44 px; the negative margin
                      keeps the row as tall as before. The title in the name tells 28 buttons
                      apart (a screen reader lists them by name). */}
                  <button
                    type="button"
                    onClick={() => toggle(key)}
                    aria-expanded={isOpen}
                    aria-controls={isOpen ? detailId : undefined}
                    aria-label={`${isOpen ? "Collapse" : "Expand"} finding: ${title}`}
                    className="focus-visible:ring-ring -m-3.5 rounded-sm p-3.5 focus-visible:ring-2 focus-visible:outline-none"
                  >
                    <ChevronRight
                      className={cn("size-4 transition-transform", isOpen && "rotate-90")}
                      aria-hidden
                    />
                  </button>
                </TableCell>
                <TableCell>
                  <SeverityBadge severity={finding.severity} />
                </TableCell>
                <TableCell className="font-medium">{title}</TableCell>
                <TableCell className="font-mono text-xs">{display(finding.check_id)}</TableCell>
                <TableCell className="text-muted-foreground max-w-xs truncate" title={location}>
                  {location}
                </TableCell>
                <TableCell>
                  <ConfidenceBadge confidence={finding.confidence} />
                </TableCell>
              </TableRow>
              {isOpen ? (
                <TableRow id={detailId}>
                  <TableCell colSpan={6} className="bg-muted/40">
                    {/* The detail is as wide as the visible part of the table (`100cqw` of the
                        scrolling wrapper, less the cell's padding) and stays in view when the
                        table scrolls sideways. A fixed width keeps a long evidence line from
                        widening the whole table; the text wraps inside it instead. */}
                    <div className="sticky left-2 w-[calc(100cqw-1rem)] space-y-3 py-2 text-sm wrap-anywhere">
                      <p>{display(finding.description, { multiLine: true })}</p>
                      <div>
                        <span className="font-semibold">Location. </span>
                        <span className="break-all">{location}</span>
                      </div>
                      <div>
                        <span className="font-semibold">Remediation. </span>
                        {display(finding.remediation, { multiLine: true })}
                      </div>
                      {finding.evidence.map((item, index) => (
                        <div key={index}>
                          <div className="text-muted-foreground text-xs font-semibold">
                            {display(item.label)}
                          </div>
                          <pre className="bg-background rounded p-2 text-xs whitespace-pre-wrap">
                            {display(item.content, { multiLine: true })}
                          </pre>
                        </div>
                      ))}
                      {finding.cwe.length > 0 ? (
                        <div className="space-x-2">
                          {finding.cwe.map((id) => (
                            <a
                              key={id}
                              href={cweUrl(id)}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="whitespace-nowrap underline"
                            >
                              CWE-{id}
                            </a>
                          ))}
                        </div>
                      ) : null}
                      {finding.references.length > 0 ? (
                        // 6 px between items: a link's 24 px touch area (WCAG 2.5.8) does not
                        // reach its neighbour.
                        <ul className="list-inside list-disc space-y-1.5">
                          {finding.references.map((href) => (
                            <li key={href}>
                              {isHttpUrl(href) ? (
                                <a
                                  href={href}
                                  target="_blank"
                                  rel="noreferrer noopener"
                                  className="underline"
                                >
                                  {href}
                                </a>
                              ) : (
                                display(href)
                              )}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              ) : null}
            </Fragment>
          );
        })}
      </TableBody>
    </Table>
  );
}
