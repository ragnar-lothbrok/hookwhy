import { type Bytes, visible } from "../core/bytes.js";
import type { Comparison } from "../core/compare.js";
import type { Cause, Explanation, Report } from "../core/explain.js";

const STATUS: Record<Report["status"], string> = {
  valid: "MATCH. The signature is right for this secret and body.",
  "outside-tolerance": "MATCH, BUT TOO OLD OR TOO NEW. The digest is right, but the timestamp is outside the allowed window.",
  explained: "NO MATCH as given. Found what reproduces the signature:",
  unexplained: "NO MATCH, and no known cause reproduces the signature.",
  "cannot-check": "CANNOT CHECK.",
};

/** `secrets` names each secret that was given, the main one first. It is used only when there is more than one. */
export function printReport(report: Report, body: Bytes, full: boolean, secrets: string[] = []): string {
  const limit = full ? Infinity : 600;
  const out: string[] = [`${report.scheme.name}: ${report.scheme.publicKey && report.status === "valid" ? "MATCH. The signature is right for this public key and body." : STATUS[report.status]}`];
  if (report.problem) out.push(`  ${report.problem}`);
  const signer = (e: Explanation | undefined, what: string) => {
    if (secrets.length > 1 && e) out.push(`  ${what}: ${e.secretIndex ? `other secret ${e.secretIndex} (${secrets[e.secretIndex]})` : `the main secret (${secrets[0]})`}`);
  };
  signer(report.explanation, "Signed with");
  if (secrets.length > 1 && report.status === "unexplained") out.push(`  None of the ${secrets.length} secrets reproduces the signature.`);
  if (report.explanation) out.push(...printExplanation(report.explanation, body, limit));
  else if (report.expected) out.push("", "What the scheme signs for your input:", `  ${visible(report.expected.signedBytes, limit)}`, ...(report.expected.signature ? [`  gives ${report.expected.signature}`] : []));
  if (report.notes.length) out.push("", "Notes:", ...report.notes.map((n) => `  - ${n}`));
  if (report.remaining.length)
    out.push("", `Tried ${report.tried.combinations} combinations. What is left:`, ...report.remaining.map((n) => `  - ${n}`));
  if (report.computed) {
    out.push("", "The signature your code calculated:");
    const c = report.computed;
    signer(c.explanation, "Made with");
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

export function printComparison(c: Comparison, full: boolean): string {
  const size = (n: number) => `${n} byte${n === 1 ? "" : "s"}`;
  const out = [`Sender's copy: ${size(c.sentLength)}. Your copy: ${size(c.receivedLength)}.`];
  if (c.same) return [...out, "SAME. The two copies are equal byte for byte."].join("\n");
  const count = c.differences.length;
  out.push(`DIFFERENT in ${count} place${count === 1 ? "" : "s"}.`);
  if (!c.aligned) out.push("The copies differ too much to line up, so the whole stretch that differs is shown as one block.");
  const limit = full ? Infinity : 20;
  const show = (b: Bytes) => (b.length ? visible(b, full ? Infinity : 80) : "(nothing)");
  for (const d of c.differences.slice(0, limit))
    out.push("", `At byte ${d.sentAt} of the sender's copy, byte ${d.receivedAt} of yours:`, `  sender: ${show(d.sent)}`, `  yours:  ${show(d.received)}`);
  if (count > limit) out.push("", `${count - limit} more not shown. Add --full to see them all.`);
  out.push("");
  if (!c.explainedBy.length) out.push("No single known change turns one copy into the other.");
  else {
    out.push("A known change explains all of it:");
    for (const k of c.explainedBy)
      out.push("", `* ${k.title}`, `  ${k.appliedTo === "received" ? "The sender's copy is your copy with" : "Your copy is the sender's copy with"}: ${k.change}`, `  Fix: ${k.fix}`);
  }
  return out.join("\n");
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
