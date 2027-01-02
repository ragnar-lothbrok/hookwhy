import type { Explanation, Report } from "./explain.js";

const VERDICT: Record<Report["status"], string> = {
  valid: "The signature matches.",
  "outside-tolerance": "The digest matches, but the timestamp is not accepted.",
  explained: "The signature does not match. The cause was found.",
  unexplained: "The signature does not match, and no known cause reproduces it.",
  "cannot-check": "The signature could not be checked.",
};

/**
 * The result as plain text for a ticket or a colleague. It never holds the body or a signature.
 * Give every secret and address in `hide`, and they are taken out of the wording too.
 */
export function reportText(report: Report, hide: (string | undefined)[] = []): string {
  const lines = [`hookwhy report`, ``, `Sender: ${report.scheme.name}`, `Result: ${VERDICT[report.status]}`];
  if (report.problem) lines.push(`Reason: ${report.problem}`);
  const causes = (e: Explanation | undefined) => {
    for (const c of e?.causes ?? []) lines.push(``, `Cause: ${c.title}`, `Reproduced with: ${c.change}.`, c.meaning, `What to do: ${c.fix}`);
  };
  causes(report.explanation);
  const own = report.computed;
  if (own) {
    const said = { same: "It is the right one for this input.", explained: "It is wrong. The cause was found.", unexplained: "It is wrong, and no known cause reproduces it.", unreadable: "It cannot be read as a digest." };
    lines.push(``, `The signature your own code calculated: ${said[own.status]}`);
    causes(own.explanation);
  }
  if (report.status === "unexplained") lines.push(``, `Combinations tried: ${report.tried.combinations}`);
  if (report.notes.length) lines.push(``, `Notes:`, ...report.notes.map((n) => `- ${n}`));
  if (report.remaining.length) lines.push(``, `What is left:`, ...report.remaining.map((n) => `- ${n}`));
  let text = `${lines.join("\n")}\n`;
  // The longest first, so that a secret inside another one leaves no rest behind.
  const words = hide.flatMap((h) => (h ? [h, h.trim()] : [])).filter((h) => h.length > 3);
  for (const word of [...new Set(words)].sort((a, b) => b.length - a.length)) text = text.replaceAll(word, "[left out]");
  return `${text}\nThe secret, the body and the signatures are left out of this report.\n`;
}
