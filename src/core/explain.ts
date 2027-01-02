import { type Bytes, concat, equal, firstDifference, toBase64, toHex } from "./bytes.js";
import { Hmac, sha256 } from "./hmac.js";
import { bodyHashIn, hashOf, isForm, withBodyHash } from "./address.js";
import { adviceFor } from "./advice.js";
import { isPublicKey, Verifier } from "./publickey.js";
import { type GenericOptions, resolveScheme, type Scheme, schemeFor, type SchemeId } from "./schemes.js";
import {
  type Address, bodyVariants, type CauseId, checksumVariants, type Change, decodedKey, type Direction, keyFor, type Message, messageVariants, paramVariants, readSignature, secretVariants, type Target, type Variant,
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
  /** The message id header value, for schemes that sign it. */
  id?: string;
  /** The full address the sender called, for schemes that sign it. */
  url?: string;
  /** The id the sender gave the webhook or endpoint, for schemes that sign it. It is not in the request. */
  endpoint?: string;
  /** Other secrets that may have signed the request, such as the one from before a change. Tried only when `secret` explains nothing. */
  otherSecrets?: string[];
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
  /** Which secret reproduced the signature: 0 for `secret`, 1 for the first of `otherSecrets`, and so on. */
  secretIndex: number;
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
  expected?: { signedBytes: Bytes; /** Left out when only the sender can sign, with its private key. */ signature?: string };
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
  id?: string;
  address?: Address;
  endpoint?: string;
  /** The body is JSON, so a scheme that signs form fields signs the address only. */
  json?: boolean;
  bodyHint?: string;
  secretHint?: string;
  problem?: string;
}

export async function explain(input: VerifyInput): Promise<Report> {
  let scheme = resolveScheme(input.scheme, input.generic);
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const headers = Object.fromEntries(Object.entries(input.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const report: Report = { status: "cannot-check", scheme, notes: [], remaining: [], tried: { combinations: 0, kinds: [] } };
  const chosen = schemeFor(scheme, headers);
  scheme = report.scheme = chosen.scheme;
  if (chosen.settings) report.notes.push("The X-Twilio-Webhooks-Signature-Settings header says that a shared key signed this request. Use that key's secret, not the Auth Token.");
  const parsed = parse(scheme, input, headers);
  if (chosen.unknown) parsed.problem = `The request says it was signed with ${chosen.unknown}. This tool knows HMAC_SHA1 and HMAC_SHA256 for Twilio.`;
  const url = input.url?.trim() || undefined;
  const needsUrl = scheme.template.includes("{url}");
  if (needsUrl && !url) parsed.problem ??= `The address is missing. ${scheme.name} signs the full address it called, such as https://example.com/webhook?a=1, so it is needed to check the signature.`;
  else if (needsUrl && !/^[a-z][a-z0-9+.-]*:\/\//i.test(url!)) parsed.problem ??= `This is not a full address: ${url}. It must start with https:// or http://.`;
  const hosts = ["host", "x-forwarded-host", "x-original-host"].flatMap((name) => (headers[name] ? [{ name, value: headers[name]! }] : []));
  parsed.json = scheme.template.includes("{params}") && !isForm(input.body, url ?? "", headers["content-type"]);
  const noHash = parsed.json && url !== undefined && bodyHashIn(url) === undefined;
  if (needsUrl && url) parsed.address = { url, hosts, ...(noHash ? { hashed: withBodyHash(url, await hashOf(input.body)) } : {}) };
  const timed = scheme.template.includes("{timestamp}");
  const needsId = scheme.template.includes("{id}");
  parsed.endpoint = input.endpoint?.trim() || undefined;
  if (scheme.endpointName && !parsed.endpoint)
    parsed.problem ??= `The ${scheme.endpointName.toLowerCase()} is missing. ${scheme.name} signs it, but does not send it with the request. Copy it from the webhook's settings at the sender.`;
  if (scheme.publicKey && !isPublicKey(input.secret, scheme.publicKey)) parsed.problem ??= badKey(scheme, input.secret);

  if (input.secret === "" && !scheme.publicKey) report.notes.push("The secret is empty. Check that the environment variable is set where your code runs.");
  noteSecret(scheme, input.secret, report.notes);

  if ((!timed || parsed.timestamp) && (!needsId || parsed.id) && (!needsUrl || parsed.address) && (!scheme.endpointName || parsed.endpoint)) {
    const [message] = messageVariants(scheme, parsed.timestamp, input.body, undefined, parsed.id, parsed.address, parsed.endpoint).standard;
    const signedBytes = concat(message!.before, signedParts(scheme, input.body, "received", parsed)[0]!.value, message!.after);
    report.expected = { signedBytes };
    if (!scheme.publicKey) {
      const digest = await new Hmac(keyFor(scheme, input.secret)).digest(scheme.algorithm, signedBytes);
      report.expected.signature = scheme.prefix + (scheme.encoding === "hex" ? toHex(digest) : toBase64(digest));
    }
  }
  if (timed && !parsed.timestamp) {
    const layout = scheme.layout;
    report.notes.push(
      layout?.kind === "pairs"
        ? `There is no ${layout.timestamp}= part in the signature header, so the timestamp is unknown. Paste the whole ${scheme.signatureHeader} header.`
        : `There is no timestamp. ${scheme.name} signs it with the body, so it is needed to check the signature.`,
    );
  }
  if (needsId && !parsed.id)
    report.notes.push(`There is no message id. ${scheme.name} signs the ${scheme.idHeader ?? "id"} header with the body, so it is needed to check the signature.`);

  const secrets = [input.secret, ...(input.otherSecrets ?? [])];
  const search = async (targets: Target[], direction: Direction) => {
    for (const [index, secret] of secrets.entries()) {
      const found = await find(scheme, input, secret, parsed, targets, direction, report);
      if (!found) continue;
      if (index) {
        found.causes.unshift(toCause({ id: "secret-other", label: `other secret ${index} used as the key, not the main secret` }, [], direction, scheme));
        found.secretChanged = true;
        found.secretIndex = index;
      }
      return found;
    }
    return undefined;
  };

  if (scheme.publicKey && input.computed?.trim()) report.notes.push(`${scheme.name} signs with a private key that only it has, so your code cannot calculate the signature. Your code has to verify it with the public key.`);
  else if (input.computed?.trim()) {
    // A label such as "v1=" or "v1," is not part of the value, so drop it quietly.
    const label = scheme.layout?.kind === "pairs" ? `${scheme.layout.signature}=` : scheme.layout ? `${scheme.layout.version},` : "";
    const trimmed = input.computed.trim();
    const text = label && trimmed.startsWith(label) ? trimmed.slice(label.length) : input.computed;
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
  // An address that had to get its hash from this body already proves the body.
  const proven = noHash && found?.causes.some((c) => c.id === "address" && c.change.startsWith("the bodySHA256"));
  if (found && parsed.json && noHash && !proven) report.notes.push("The address has no bodySHA256 part, and the signature covers the address only. So this says nothing about whether the body was changed.");
  if (found && parsed.json && !(await checkBodyHash(report, found, input.body, url!, scheme))) return report;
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
  if (report.status === "unexplained") report.remaining = remaining(scheme, secrets.length > 1);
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
  const id = input.id?.trim() || (scheme.idHeader && headers[scheme.idHeader]?.trim()) || undefined;
  if (!raw) {
    const plain = scheme.id === "standardwebhooks" && headers["x-gitlab-token"] !== undefined;
    const problem = plain
      ? "This request has GitLab's X-Gitlab-Token header and no webhook-signature header. That token is a plain value to compare with your own, not a signature, so there is nothing to work out here. Signatures are sent once the webhook has a signing token."
      : `No signature was given. ${scheme.name} sends it in the ${scheme.signatureHeader} header.`;
    return { targets: [], timestamp, id, problem };
  }

  const layout = scheme.layout;
  if (layout?.kind === "list") {
    const targets: Target[] = [];
    const entries = raw.split(/\s+/).filter(Boolean);
    const versions = entries.map((e) => /^([A-Za-z0-9]+),(.+)$/.exec(e));
    for (const v of versions) if (v?.[1] === layout.version) targets.push(...readSignature(v[2]!, scheme));
    if (!targets.length && versions.every((v) => !v))
      targets.push(...readSignature(raw, scheme, [{ id: "signature-part", label: `only the digest given, without ${layout.version}, in front of it` }]));
    if (targets.length) return { targets, timestamp, id };
    const other = versions.find((v) => v && v[1] !== layout.version)?.[1];
    const problem = other
      ? other === "v2a"
        ? "The header only has v2a entries. Those are made with a private key, not a shared secret. Check them with the scheme standardwebhookskey and the sender's public key."
        : other === "v1" && scheme.publicKey
          ? "The header only has v1 entries. Those are made with a shared secret. Check them with the scheme standardwebhooks."
          : `The header only has ${other} entries, which this tool cannot check. It checks the ${layout.version} entries.`
      : unreadable(raw, scheme);
    return { targets, timestamp, id, problem };
  }

  if (layout?.kind !== "pairs") {
    // GitHub's old header is recognised by its sha1= prefix as well.
    if (scheme.id === "github" && !given.length && raw.startsWith("sha1=")) given.push(wrongHeader("x-hub-signature", scheme));
    const targets = given.length
      ? readSignature(raw.replace(/^sha1=/, ""), { ...scheme, prefix: "", algorithm: "sha1" }, given)
      : readSignature(raw, scheme);
    return targets.length ? { targets, timestamp, id } : { targets, timestamp, id, problem: unreadable(raw, scheme) };
  }

  const parts = raw.split(layout.separator).map((p) => p.trim().split(/=(.*)/s));
  const values = (name: string) => parts.filter((p) => p[0] === name && p[1]).map((p) => p[1]!);
  const targets: Target[] = [];
  for (const v of values(layout.signature)) targets.push(...readSignature(v, scheme));
  if (scheme.id === "stripe")
    for (const v of values("v0"))
      targets.push(...readSignature(v, scheme, [{ id: "signature-part", label: "the v0 entry used, which Stripe says to ignore" }]));
  if (!targets.length && !values(layout.timestamp).length)
    targets.push(...readSignature(raw, scheme, [{ id: "signature-part", label: `only the digest given, without the ${layout.timestamp}= and ${layout.signature}= parts of the header` }]));
  const result: Parsed = { targets, timestamp: values(layout.timestamp)[0] ?? timestamp, id };
  if (scheme.id === "stripe") Object.assign(result, { bodyHint: values("payload")[0], secretHint: values("secret")[0] });
  if (!targets.length) result.problem = unreadable(raw, scheme);
  return result;
}

const wrongHeader = (name: string, scheme: Scheme): Change => ({
  id: "signature-part",
  label: `the ${name} header used, which carries HMAC-SHA1, instead of ${scheme.signatureHeader}`,
});

function unreadable(raw: string, scheme: Scheme): string {
  const digest = scheme.publicKey ? `<signature in ${scheme.encoding}>` : `<${scheme.algorithm} digest in ${scheme.encoding}>`;
  const layout = scheme.layout;
  const wanted =
    layout?.kind === "pairs" ? `${layout.timestamp}=<seconds>${layout.separator}${layout.signature}=${digest}` : layout ? `${layout.version},${digest}` : `${scheme.prefix}${digest}`;
  return `This text (${raw.length} characters) cannot be read as a signature. It may be cut short or come from another header. ${scheme.name} should look like: ${wanted}`;
}

/** The part of the message that comes from the body: the body itself, or its form fields. */
const signedParts = (scheme: Scheme, body: Bytes, direction: Direction, parsed: Parsed): Variant<Bytes>[] =>
  scheme.template.includes("{params}") ? paramVariants(body, direction, parsed.json ?? false) : scheme.template.includes("{crc32}") ? checksumVariants(body, direction) : bodyVariants(body, direction);

/**
 * Twilio signs the address of a JSON request, and the address holds a hash of the body.
 * So the body needs its own check. Adds a cause, or returns false when nothing explains the hash.
 */
async function checkBodyHash(report: Report, found: Explanation, body: Bytes, url: string, scheme: Scheme): Promise<boolean> {
  const hash = bodyHashIn(url)?.toLowerCase();
  if (hash === undefined) return true;
  for (const v of bodyVariants(body, "received")) {
    if ((await hashOf(v.value)) !== hash) continue;
    found.causes.push(...v.changes.map((x) => toCause(x, v.also, "received", scheme)));
    if (v.changes.length) Object.assign(found, { signedBody: v.value, bodyDiffersAt: firstDifference(v.value, body) });
    return true;
  }
  report.status = "unexplained";
  report.notes.push("The signature is right for the address, but the bodySHA256 value in the address is not the hash of this body, and no known change to the body gives it. So the secret and the address are right, and the body is not the one that was sent.");
  report.remaining = ["A body changed in a way that cannot be undone, or a body from another delivery."];
  return false;
}

interface Combination {
  secret: Variant<Bytes>;
  body: Variant<Bytes>;
  message: Message;
}

/** Looks for the smallest set of changes that reproduces one of the targets. */
async function find(
  scheme: Scheme, input: VerifyInput, secret: string, parsed: Parsed, targets: Target[], direction: Direction, report: Report,
): Promise<Explanation | undefined> {
  const secrets = secretVariants(secret, direction, scheme);
  const bodies = signedParts(scheme, input.body, direction, parsed);
  const { standard, window } = messageVariants(scheme, parsed.timestamp, input.body, input.timestamp?.trim(), parsed.id, parsed.address, parsed.endpoint);
  const verifiers = scheme.publicKey ? new Map(secrets.map((s) => [s, new Verifier(scheme.publicKey!, s.value, scheme.hashFirst)])) : undefined;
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
          if (verifiers) {
            for (const target of targets) if (await verifiers.get(c.secret)!.matches(bytes, target.digest)) return { c, bytes, target };
            return undefined;
          }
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
        secretIndex: 0,
        // Form fields and a checksum are not the body, so an offset between the two would mean nothing.
        bodyDiffersAt: /\{(params|crc32)\}/.test(scheme.template) ? undefined : firstDifference(c.body.value, input.body),
      };
    }
  }
  return undefined;
}

function badKey(scheme: Scheme, text: string): string {
  const start = text.trim() ? "This cannot be read as a public key." : "The public key is missing.";
  return `${start} ${scheme.name} signs with a private key that only it has, and you check with its public key. Use ${scheme.secretName}.`;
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
  if (scheme.id === "notion" && s && !s.startsWith("secret_")) notes.push("Notion's verification tokens start with secret_. This one does not.");
  if (scheme.id === "paddle" && s && !s.startsWith("pdl_ntfset_")) notes.push("Paddle's secret keys for notification destinations start with pdl_ntfset_. This one does not.");
  if (scheme.id === "twilio" && /^(AC|SK)[0-9a-f]{32}$/i.test(s)) notes.push("The secret looks like a Twilio SID, which is a name and not a secret. Requests are signed with the Auth Token or a shared key's secret.");
  if (scheme.secretKey === "base64" && s && !decodedKey(s))
    notes.push(`The secret cannot be decoded from base64. ${scheme.name} secrets are whsec_ followed by base64 text, and the decoded bytes are the key. The text of the secret was used as the key here.`);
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

function remaining(scheme: Scheme, severalSecrets: boolean): string[] {
  const list = scheme.publicKey ? [
    `The public key of another application or account. Copy it again: ${scheme.secretName}.`,
    ...(scheme.endpointName ? [`Another ${scheme.endpointName.toLowerCase()}. Copy it from the settings of the webhook that sent this request.`] : []),
    "A body changed in a way that cannot be undone, such as reordered keys, 1.0 turned into 1, or fields added, removed or cut off.",
    "A header and body that come from two different deliveries.",
    "A request that did not come from the provider. Some senders make bad requests on purpose, to test that you refuse them.",
  ] : [
    `A wrong secret. This tool cannot tell a wrong secret from a changed body. Copy it again: ${scheme.secretName}.`,
    ...(severalSecrets ? [] : ["A secret that was changed lately. Give the old and the new secret together and this tool says which one signed the request."]),
    "A body changed in a way that cannot be undone, such as reordered keys, 1.0 turned into 1, or fields added, removed or cut off.",
    "A header and body that come from two different deliveries.",
    "More than two of the known causes at once, not counting how the signature itself is written.",
    "A request that did not come from the provider.",
  ];
  if (scheme.id === "stripe") list.splice(1, 0, "The secret of another endpoint. The secret printed by stripe listen differs from the one in the Dashboard, and test and live endpoints differ too.");
  if (scheme.id === "shopify") list.splice(1, 0, "A recently rotated client secret. Shopify can keep signing with the old one for up to an hour.");
  if (scheme.id === "razorpay") list.splice(1, 0, "A retried delivery signed with the webhook secret you had before changing it.");
  if (scheme.template.includes("{url}")) list.splice(1, 0, "A different address. Copy it exactly as it is set at the sender, with the query string. This tool tries http and https, the port, a slash at the end and the host names in the headers, but not another path.");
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
