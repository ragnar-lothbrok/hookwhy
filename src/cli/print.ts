import { type Bytes, visible } from "../core/bytes.js";
import type { Cause, Explanation, Report } from "../core/explain.js";

const STATUS: Record<Report["status"], string> = {
  valid: "MATCH. The signature is right for this secret and body.",
  "outside-tolerance": "MATCH, BUT TOO OLD OR TOO NEW. The digest is right, but the timestamp is outside the allowed window.",
  explained: "NO MATCH as given. Found what reproduces the signature:",
  unexplained: "NO MATCH, and no known cause reproduces the signature.",
  "cannot-check": "CANNOT CHECK.",
};

export function printReport(report: Report, body: Bytes, full: boolean): string {
  const limit = full ? Infinity : 600;
  const out: string[] = [`${report.scheme.name}: ${STATUS[report.status]}`];
  if (report.problem) out.push(`  ${report.problem}`);
  if (report.explanation) out.push(...printExplanation(report.explanation, body, limit));
  else if (report.expected) out.push("", "What the scheme signs for your input:", `  ${visible(report.expected.signedBytes, limit)}`, `  gives ${report.expected.signature}`);
  if (report.notes.length) out.push("", "Notes:", ...report.notes.map((n) => `  - ${n}`));
  if (report.remaining.length)
    out.push("", `Tried ${report.tried.combinations} combinations. What is left:`, ...report.remaining.map((n) => `  - ${n}`));
  if (report.computed) {
    out.push("", "The signature your code calculated:");
    const c = report.computed;
    if (c.status === "unreadable") out.push("  It cannot be read as a hex or base64 digest.");
    else if (c.status === "unexplained") out.push("  No known mistake reproduces it from this secret and body.");
    else if (c.status === "same")
      out.push(
        "  It is right for this secret, body and timestamp.",
        report.status === "valid" || report.status === "outside-tolerance"
          ? "  So look at how your code compares the two values, and at its timestamp check."
          : "  So your calculation is fine, and the secret, body or header is not the one the sender used.",
      );
    else out.push("  Found what reproduces it:", ...printExplanation(c.explanation!, body, limit));
  }
  out.push("", `Docs: ${report.scheme.docs.map((d) => d.url).join("  ")}`);
  return out.join("\n");
}

function printExplanation(e: Explanation, body: Bytes, limit: number): string[] {
  const out = e.causes.flatMap(printCause);
  out.push("", `Signed bytes (${e.signedBytes.length}):`, `  ${visible(e.signedBytes, limit)}`);
  if (e.bodyDiffersAt !== undefined) {
    const from = Math.max(0, e.bodyDiffersAt - 12);
    const cut = (b: Bytes) => visible(b.subarray(from, e.bodyDiffersAt! + 24)) || "(nothing)";
    out.push(`First difference from the body you gave, at byte ${e.bodyDiffersAt}:`, `  signed: ${cut(e.signedBody)}`, `  yours:  ${cut(body)}`);
  }
  if (e.secretChanged) out.push("The key also differs from the secret you gave, as described above.");
  return out;
}

function printCause(c: Cause): string[] {
  return [
    "",
    `* ${c.title}`,
    `  Reproduced with: ${c.change}`,
    ...(c.sameAs.length ? [`  The same bytes also come from: ${c.sameAs.join("; ")}`] : []),
    `  ${c.meaning}`,
    `  Fix: ${c.fix}`,
  ];
}
