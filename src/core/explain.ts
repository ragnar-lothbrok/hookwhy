import { type Bytes, concat, equal, firstDifference, toBase64, toHex, utf8 } from "./bytes.js";
import { Hmac, sha256 } from "./hmac.js";
import { adviceFor } from "./advice.js";
import { type GenericOptions, resolveScheme, type Scheme, type SchemeId } from "./schemes.js";
import {
  bodyVariants, type CauseId, type Change, type Direction, type Message, messageVariants, readSignature, secretVariants, type Target, type Variant,
} from "./variants.js";

export interface VerifyInput {
  scheme: SchemeId;
  secret: string;
  body: Bytes;
  /** The signature header value, exactly as received. */
  signature?: string;
  /** All request headers. Used to find the signature and timestamp when they are not given. */
  headers?: Record<string, string>;
  /** The timestamp header value, or the timestamp your code used. */
  timestamp?: string;
  /** The signature your own code calculated, if you have it. */
  computed?: string;
  /** Unix seconds. Defaults to the clock. */
  now?: number;
  toleranceSeconds?: number;
  generic?: GenericOptions;
}

export interface Cause {
  id: CauseId;
  title: string;
  /** The change that was applied to reproduce the signature. */
  change: string;
  meaning: string;
  fix: string;
  /** Other changes that give exactly the same bytes, so they cannot be told apart. */
  sameAs: string[];
}

export interface Explanation {
  causes: Cause[];
  /** The exact bytes that reproduce the signature. */
  signedBytes: Bytes;
  signedBody: Bytes;
  secretChanged: boolean;
  /** Offset of the first byte where the signed body differs from the body supplied. */
  bodyDiffersAt?: number;
}

export type Status = "valid" | "outside-tolerance" | "explained" | "unexplained" | "cannot-check";

export interface Report {
  status: Status;
  scheme: Scheme;
  /** Set when a signature was reproduced, with or without changes. */
  explanation?: Explanation;
  /** What the documented scheme signs for the inputs given. */
  expected?: { signedBytes: Bytes; signature: string };
  /** Facts seen in the input. They are hints, not reproduced causes. */
  notes: string[];
  /** What is left when nothing reproduced the signature. */
  remaining: string[];
  tried: { combinations: number; kinds: string[] };
  /** Result for the signature the user's own code calculated. */
  computed?: { status: "same" | "explained" | "unexplained" | "unreadable"; explanation?: Explanation };
  problem?: string;
}

interface Parsed {
  targets: Target[];
  timestamp?: string;
  bodyHint?: string;
  secretHint?: string;
  problem?: string;
}

export async function explain(input: VerifyInput): Promise<Report> {
  const scheme = resolveScheme(input.scheme, input.generic);
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const headers = Object.fromEntries(Object.entries(input.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const report: Report = { status: "cannot-check", scheme, notes: [], remaining: [], tried: { combinations: 0, kinds: [] } };
  const parsed = parse(scheme, input, headers);
  const timed = scheme.template.includes("{timestamp}");

  if (input.secret === "") report.notes.push("The secret is empty. Check that the environment variable is set where your code runs.");
  noteSecret(scheme, input.secret, report.notes);

  if (!timed || parsed.timestamp) {
    const [message] = messageVariants(scheme, parsed.timestamp, input.body).standard;
    const signedBytes = concat(message!.before, input.body, message!.after);
    const digest = await new Hmac(utf8(input.secret)).digest(scheme.algorithm, signedBytes);
    report.expected = { signedBytes, signature: scheme.prefix + (scheme.encoding === "hex" ? toHex(digest) : toBase64(digest)) };
  } else {
    report.notes.push(
      scheme.id === "stripe"
        ? "There is no t= part in the signature header, so the timestamp is unknown. Paste the whole Stripe-Signature header."
        : `There is no timestamp. ${scheme.name} signs it with the body, so it is needed to check the signature.`,
    );
  }

  const search = (targets: Target[], direction: Direction) => find(scheme, input, parsed.timestamp, targets, direction, report);

  if (input.computed?.trim()) {
    // In Stripe's header "v1=" is a label, not part of the value, so drop it quietly.
    const text = scheme.id === "stripe" ? input.computed.trim().replace(/^v1=/, "") : input.computed;
    const targets = readSignature(text, scheme);
    if (!targets.length) report.computed = { status: "unreadable" };
    else {
      const found = await search(targets, "computed");
      report.computed = !found ? { status: "unexplained" } : { status: found.causes.length ? "explained" : "same", explanation: found };
    }
  }

  if (parsed.problem) {
    report.problem = parsed.problem;
    return report;
  }

  const found = await search(parsed.targets, "received");
  if (found) {
    report.explanation = found;
    report.status = found.causes.length ? "explained" : "valid";
    const tolerance = input.toleranceSeconds ?? scheme.toleranceSeconds;
    if (timed && tolerance && parsed.timestamp && /^\d+$/.test(parsed.timestamp)) {
      const seconds = parsed.timestamp.length > 11 ? Math.floor(Number(parsed.timestamp) / 1000) : Number(parsed.timestamp);
      const age = now - seconds;
      if (Math.abs(age) > tolerance) {
        const label = `the timestamp is ${duration(Math.abs(age))} ${age > 0 ? "old" : "in the future"}; the limit used here is ${duration(tolerance)}`;
        found.causes.push(toCause({ id: "timestamp-expired", label }, [], "received", scheme));
        if (report.status === "valid") report.status = "outside-tolerance";
      }
    }
  } else {
    report.status = "unexplained";
  }

  await hints(report, input, parsed);
  if (report.status === "unexplained") report.remaining = remaining(scheme);
  return report;
}

function parse(scheme: Scheme, input: VerifyInput, headers: Record<string, string>): Parsed {
  let raw = input.signature?.trim();
  const given: Change[] = [];
  if (raw) {
    // Accept a pasted "Header-Name: value" line.
    const line = /^([A-Za-z][A-Za-z0-9-]*):\s*([\s\S]*)$/.exec(raw);
    if (line) {
      const other = scheme.otherHeaders.find((h) => h.name === line[1]!.toLowerCase());
      if (other?.mistake) given.push(wrongHeader(other.name, scheme));
      raw = line[2]!.trim();
    }
  } else {
    raw = headers[scheme.signatureHeader]?.trim();
    for (const other of scheme.otherHeaders) {
      if (raw || !headers[other.name]) continue;
      raw = headers[other.name]!.trim();
      if (other.mistake) given.push(wrongHeader(other.name, scheme));
    }
  }
  const timestamp = input.timestamp?.trim() || (scheme.timestampHeader && headers[scheme.timestampHeader]?.trim()) || undefined;
  if (!raw) return { targets: [], timestamp, problem: `No signature was given. ${scheme.name} sends it in the ${scheme.signatureHeader} header.` };

  if (scheme.id !== "stripe") {
    // GitHub's old header is recognised by its sha1= prefix as well.
    if (scheme.id === "github" && !given.length && raw.startsWith("sha1=")) given.push(wrongHeader("x-hub-signature", scheme));
    const targets = given.length
      ? readSignature(raw.replace(/^sha1=/, ""), { ...scheme, prefix: "", algorithm: "sha1" }, given)
      : readSignature(raw, scheme);
    return targets.length ? { targets, timestamp } : { targets, timestamp, problem: unreadable(raw, scheme) };
  }

  const parts = raw.split(",").map((p) => p.trim().split(/=(.*)/s));
  const values = (name: string) => parts.filter((p) => p[0] === name && p[1]).map((p) => p[1]!);
  const targets: Target[] = [];
  for (const v of values("v1")) targets.push(...readSignature(v, scheme));
  for (const v of values("v0"))
    targets.push(...readSignature(v, scheme, [{ id: "signature-part", label: "the v0 entry used, which Stripe says to ignore" }]));
  if (!targets.length && !values("t").length) targets.push(...readSignature(raw, scheme, [{ id: "signature-part", label: "only the digest given, without the t= and v1= parts of the header" }]));
  const result: Parsed = { targets, timestamp: values("t")[0] ?? timestamp, bodyHint: values("payload")[0], secretHint: values("secret")[0] };
  if (!targets.length) result.problem = unreadable(raw, scheme);
  return result;
}

const wrongHeader = (name: string, scheme: Scheme): Change => ({
  id: "signature-part",
  label: `the ${name} header used, which carries HMAC-SHA1, instead of ${scheme.signatureHeader}`,
});

function unreadable(raw: string, scheme: Scheme): string {
  const wanted = scheme.id === "stripe" ? "t=<seconds>,v1=<64 hex characters>" : `${scheme.prefix}<${scheme.algorithm} digest in ${scheme.encoding}>`;
  return `This text (${raw.length} characters) cannot be read as a signature. It may be cut short or come from another header. ${scheme.name} should look like: ${wanted}`;
}

interface Combination {
  secret: Variant<Bytes>;
  body: Variant<Bytes>;
  message: Message;
}

/** Looks for the smallest set of changes that reproduces one of the targets. */
async function find(
  scheme: Scheme, input: VerifyInput, timestamp: string | undefined, targets: Target[], direction: Direction, report: Report,
): Promise<Explanation | undefined> {
  const secrets = secretVariants(input.secret, direction);
  const bodies = bodyVariants(input.body, direction);
  const { standard, window } = messageVariants(scheme, timestamp, input.body, input.timestamp?.trim());
  const hmacs = new Map(secrets.map((s) => [s, new Hmac(s.value)]));
  const algorithms = [...new Set(targets.map((t) => t.algorithm))];
  const kinds = new Set(report.tried.kinds);

  const byCost: Combination[][] = [[], [], []];
  for (const secret of secrets)
    for (const body of bodies)
      for (const message of standard) byCost[secret.changes.length + body.changes.length + message.changes.length]?.push({ secret, body, message });
  if (secrets[0] && bodies[0]) for (const message of window) byCost[1]!.push({ secret: secrets[0], body: bodies[0], message });

  // Large bodies are hashed once per attempt, so keep to single changes there.
  if (input.body.length > 1024 * 1024) byCost.length = 2;

  const BATCH = 256;
  for (const list of byCost) {
    for (let at = 0; at < list.length; at += BATCH) {
      const batch = list.slice(at, at + BATCH);
      const hits = await Promise.all(
        batch.map(async (c) => {
          const bytes = concat(c.message.before, c.body.value, c.message.after);
          for (const algorithm of algorithms) {
            const digest = await hmacs.get(c.secret)!.digest(algorithm, bytes);
            const target = targets.find((t) => t.algorithm === algorithm && equal(t.digest, digest));
            if (target) return { c, bytes, target };
          }
          return undefined;
        }),
      );
      report.tried.combinations += batch.length * algorithms.length;
      for (const c of batch) for (const x of [...c.secret.changes, ...c.body.changes, ...c.message.changes]) kinds.add(adviceFor(x.id, direction, scheme).title);
      report.tried.kinds = [...kinds];
      const hit = hits.find(Boolean);
      if (!hit) continue;
      const { c, bytes, target } = hit;
      const causes = [
        ...c.body.changes.map((x) => toCause(x, c.body.also, direction, scheme)),
        ...c.secret.changes.map((x) => toCause(x, c.secret.also, direction, scheme)),
        ...c.message.changes.map((x) => toCause(x, [], direction, scheme)),
        ...target.changes.map((x) => toCause(x, [], direction, scheme)),
      ];
      return {
        causes,
        signedBytes: bytes,
        signedBody: c.body.value,
        secretChanged: c.secret.changes.length > 0,
        bodyDiffersAt: firstDifference(c.body.value, input.body),
      };
    }
  }
  return undefined;
}

function toCause(change: Change, also: Change[], direction: Direction, scheme: Scheme): Cause {
  return { id: change.id, change: change.label, ...adviceFor(change.id, direction, scheme), sameAs: also.map((a) => a.label) };
}

function noteSecret(scheme: Scheme, secret: string, notes: string[]): void {
  const s = secret.trim();
  if (scheme.id === "stripe" && /^(sk|rk|pk)_(test|live)_/.test(s)) notes.push("The secret looks like a Stripe API key. Webhooks are signed with the endpoint's signing secret, which starts with whsec_.");
  else if (scheme.id === "stripe" && s && !s.includes("whsec_")) notes.push("Stripe signing secrets start with whsec_. This one does not.");
  if (scheme.id === "slack" && /^(xox[a-z]-|xapp-)/.test(s)) notes.push("The secret looks like a Slack token. Requests are signed with the app's signing secret.");
  if (scheme.id === "razorpay" && /^rzp_(test|live)_/.test(s)) notes.push("The secret looks like a Razorpay API key ID. Webhooks are signed with the webhook secret.");
}

/** Stripe may add unsigned debugging entries to its header. They narrow things down but prove nothing. */
async function hints(report: Report, input: VerifyInput, parsed: Parsed): Promise<void> {
  if (report.status !== "unexplained") return;
  if (parsed.bodyHint && /^[0-9a-f]{6,64}$/.test(parsed.bodyHint)) {
    const matches = async (body: Bytes) => toHex(await sha256(body)).endsWith(parsed.bodyHint!);
    if (await matches(input.body)) {
      report.notes.push("The payload entry in the Stripe header matches your body. That entry is not signed, but it suggests the body is intact and the secret is wrong.");
    } else {
      let found: string | undefined;
      for (const v of bodyVariants(input.body, "received")) {
        if (await matches(v.value)) {
          found = v.changes.map((c) => c.label).join(" and ");
          break;
        }
      }
      report.notes.push(
        found
          ? `The payload entry in the Stripe header matches your body with: ${found}. The signature still does not match, so the secret is probably wrong as well. That entry is not signed, so treat it as a hint.`
          : "The payload entry in the Stripe header does not match your body, which suggests the body was changed. That entry is not signed, so treat it as a hint.",
      );
    }
  }
  const tail = parsed.secretHint && /([A-Za-z0-9]{4})$/.exec(parsed.secretHint)?.[1];
  if (tail) {
    report.notes.push(
      input.secret.trim().endsWith(tail)
        ? `The secret entry in the Stripe header ends in ${tail}, and so does your secret. That entry is not signed, so treat it as a hint.`
        : `The secret entry in the Stripe header ends in ${tail}, but your secret does not. You are probably using the secret of another endpoint. That entry is not signed, so treat it as a hint.`,
    );
  }
}

function remaining(scheme: Scheme): string[] {
  const list = [
    `A wrong secret. This tool cannot tell a wrong secret from a changed body. Copy it again: ${scheme.secretName}.`,
    "A body changed in a way that cannot be undone, such as reordered keys, 1.0 turned into 1, or fields added, removed or cut off.",
    "A header and body that come from two different deliveries.",
    "More than two of the known causes at once, not counting how the signature itself is written.",
    "A request that did not come from the provider.",
  ];
  if (scheme.id === "stripe") list.splice(1, 0, "The secret of another endpoint. The secret printed by stripe listen differs from the one in the Dashboard, and test and live endpoints differ too.");
  if (scheme.id === "shopify") list.splice(1, 0, "A recently rotated client secret. Shopify can keep signing with the old one for up to an hour.");
  if (scheme.id === "razorpay") list.splice(1, 0, "A retried delivery signed with the webhook secret you had before changing it.");
  if (scheme.id === "generic") list.splice(1, 0, "Different settings: algorithm, encoding, or the way the signed message is put together.");
  return list;
}

export function duration(seconds: number): string {
  const units: [number, string][] = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]];
  for (const [size, name] of units) {
    if (seconds >= size) {
      const n = Math.floor(seconds / size);
      return `${n} ${name}${n === 1 ? "" : "s"}`;
    }
  }
  return "0 seconds";
}
