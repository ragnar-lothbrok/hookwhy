import { addressVariants, formFields, joinFields } from "./address.js";
import {
  type Bytes, concat, decodeUtf8, equal, fromBase64, fromHex, latin1ToString, stringToLatin1, toBase64, utf8,
} from "./bytes.js";
import { type Algorithm, DIGEST_LENGTH } from "./hmac.js";
import { ESCAPINGS, LAYOUTS, print, sortKeys, tokenize } from "./json.js";
import { crc32, keyVariants, readPublicSignature } from "./publickey.js";
import type { Scheme } from "./schemes.js";

export type CauseId =
  | "json-reserialised" | "newline" | "charset" | "body-encoding" | "body-lost" | "form-reencoded"
  | "secret-whitespace" | "secret-prefix" | "secret-quotes" | "secret-decoding" | "secret-missing" | "secret-other"
  | "signature-encoding" | "signature-part" | "signature-case" | "algorithm"
  | "timestamp-value" | "message-format" | "address" | "timestamp-expired";

/** One change that was applied, in words that follow "after:" or "with:". */
export interface Change {
  id: CauseId;
  label: string;
}

export interface Variant<T> {
  value: T;
  changes: Change[];
  /** Other changes that lead to exactly the same bytes. */
  also: Change[];
}

/**
 * "received": looking for what the sender signed. "computed": looking for what
 * the user's own code hashed. A few changes only make sense for the second.
 */
export type Direction = "received" | "computed";

class ByteVariants {
  readonly list: Variant<Bytes>[] = [];
  private readonly byLength = new Map<number, Variant<Bytes>[]>();

  add(value: Bytes | undefined, ...changes: Change[]): void {
    if (!value) return;
    const bucket = this.byLength.get(value.length) ?? [];
    const same = bucket.find((v) => equal(v.value, value));
    if (same) {
      const change = changes[0];
      if (change && changes.length === 1 && same.changes.length === 1 && same.changes[0]!.id !== change.id) same.also.push(change);
      return;
    }
    const variant = { value, changes, also: [] };
    bucket.push(variant);
    this.byLength.set(value.length, bucket);
    this.list.push(variant);
  }
}

const BIG_BODY = 256 * 1024;

export function bodyVariants(body: Bytes, direction: Direction): Variant<Bytes>[] {
  const out = new ByteVariants();
  out.add(body);
  const text = decodeUtf8(body);
  const one = (id: CauseId, label: string, value: Bytes | undefined) => out.add(value, { id, label });

  for (const [label, value] of newlineEdits(body)) one("newline", label, value);

  if (text !== undefined) {
    for (const [label, value] of jsonEdits(text)) one("json-reserialised", label, utf8(value));
    for (const [label, value] of formEdits(text)) one("form-reencoded", label, utf8(value));
  }

  // Character sets
  if (text !== undefined && /[^\x00-\x7f]/.test(text)) {
    one("charset", "text sent as Latin-1 instead of UTF-8", stringToLatin1(text));
    one("charset", "UTF-8 text that had been read as Latin-1 turned back into its original bytes", undoLatin1(text));
    one("charset", "accented characters in composed form (Unicode NFC)", utf8(text.normalize("NFC")));
    one("charset", "accented characters in decomposed form (Unicode NFD)", utf8(text.normalize("NFD")));
    one("charset", "text sent as UTF-16 little endian", utf16le(text));
  }
  if (body.some((b) => b > 0x7f)) {
    one("charset", "the bytes read as Latin-1 and written back as UTF-8", utf8(latin1ToString(body)));
    if (text === undefined) one("charset", "invalid UTF-8 replaced with U+FFFD", utf8(new TextDecoder("utf-8", { ignoreBOM: true }).decode(body)));
    if (text !== undefined) {
      one("charset", "each non-ASCII character replaced with ?", utf8(text.replace(/[^\x00-\x7f]/gu, "?")));
      one("charset", "non-ASCII characters dropped", utf8(text.replace(/[^\x00-\x7f]/gu, "")));
    }
  }
  if (text?.startsWith("\ufeff")) one("charset", "the byte order mark at the start removed", body.subarray(3));
  else one("charset", "a UTF-8 byte order mark added at the start", concat(new Uint8Array([0xef, 0xbb, 0xbf]), body));

  // Wrapped bodies
  if (text !== undefined) {
    one("body-encoding", "the body decoded from base64", fromBase64(text.trim()));
    const inner = parsed(text);
    if (typeof inner === "string") one("body-encoding", "the JSON string unwrapped to the text inside it", utf8(inner));
    one("body-encoding", "the whole body wrapped in one more JSON string", utf8(JSON.stringify(text)));
  }
  one("body-encoding", "the body encoded as base64", utf8(toBase64(body)));

  one("body-lost", "an empty body", new Uint8Array());
  if (direction === "computed") {
    for (const lost of ["[object Object]", "undefined", "null", "{}"])
      one("body-lost", `the text ${lost} in place of the body`, utf8(lost));
  }

  // Newline changes on top of one other change.
  if (body.length <= BIG_BODY) {
    for (const base of [...out.list]) {
      if (base.changes.length !== 1 || base.changes[0]!.id === "newline" || base.changes[0]!.id === "body-lost") continue;
      for (const [label, value] of newlineEdits(base.value)) out.add(value, base.changes[0]!, { id: "newline", label });
    }
  }
  return out.list;
}

/** What can follow the address when a sender signs the form fields and not the body bytes. */
export function paramVariants(body: Bytes, direction: Direction, json: boolean): Variant<Bytes>[] {
  const out = new ByteVariants();
  const fields = json ? [] : formFields(body);
  const plain = (list: [string, string][]) => utf8(list.map(([name, value]) => name + value).join(""));
  const one = (id: CauseId, label: string, value: Bytes) => out.add(value, { id, label });
  out.add(utf8(joinFields(fields)));
  if (!json) {
    one("message-format", "the form fields in the order they arrived, not sorted by name", plain(fields));
    one("message-format", "the form fields sorted without regard to upper and lower case", plain([...fields].sort(([a], [b]) => (a.toLowerCase() < b.toLowerCase() ? -1 : a.toLowerCase() > b.toLowerCase() ? 1 : 0))));
    one("message-format", "repeated form fields kept", plain([...fields].sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))));
    one("message-format", "only the address signed, without the form fields", new Uint8Array());
    one("form-reencoded", "form fields with an empty value left out", utf8(joinFields(fields.filter(([, value]) => value !== ""))));
    one("form-reencoded", "spaces at the edges of form values removed", utf8(joinFields(fields.map(([name, value]): [string, string] => [name, value.trim()]))));
  }
  one("message-format", json ? "the body added after the address" : "the raw body added after the address, not the form fields", body);
  if (!json) for (const v of bodyVariants(body, direction)) if (v.changes.length) out.add(utf8(joinFields(formFields(v.value))), ...v.changes);
  return out.list;
}

function* newlineEdits(body: Bytes): Generator<[string, Bytes]> {
  const LF = 0x0a;
  const CR = 0x0d;
  const n = body.length;
  if (body[n - 1] === LF && body[n - 2] === CR) yield ["the trailing CRLF removed", body.subarray(0, n - 2)];
  if (body[n - 1] === LF) yield ["the trailing newline removed", body.subarray(0, n - 1)];
  yield ["a trailing newline (LF) added", concat(body, new Uint8Array([LF]))];
  yield ["a trailing CRLF added", concat(body, new Uint8Array([CR, LF]))];
  if (body.includes(CR)) yield ["CRLF line endings changed to LF", mapNewlines(body, false)];
  if (body.includes(LF)) yield ["LF line endings changed to CRLF", mapNewlines(body, true)];
  const space = (b: number | undefined) => b === 0x20 || b === 0x09 || b === LF || b === CR;
  let start = 0;
  let end = n;
  while (start < end && space(body[start])) start++;
  while (end > start && space(body[end - 1])) end--;
  yield ["whitespace at the end removed", body.subarray(0, end)];
  yield ["whitespace at the start and end removed", body.subarray(start, end)];
}

function mapNewlines(body: Bytes, crlf: boolean): Bytes {
  const out: number[] = [];
  for (let i = 0; i < body.length; i++) {
    const b = body[i]!;
    if (b === 0x0d && body[i + 1] === 0x0a) continue;
    if (b === 0x0a && crlf) out.push(0x0d);
    out.push(b);
  }
  return new Uint8Array(out);
}

function parsed(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function* jsonEdits(text: string): Generator<[string, string]> {
  const tokens = tokenize(text);
  if (!tokens) return;
  const value = parsed(text);
  if (typeof value !== "object" || value === null) return;
  for (const escaping of ESCAPINGS)
    for (const layout of LAYOUTS) yield [escaping.label ? `${layout.label}, ${escaping.label}` : layout.label, print(tokens, layout, escaping)];
  yield ["JSON.parse followed by JSON.stringify", JSON.stringify(value)];
  yield ["JSON.parse followed by JSON.stringify with 2-space indent", JSON.stringify(value, null, 2)];
  const sorted = tokenize(JSON.stringify(sortKeys(value)))!;
  for (const layout of LAYOUTS) yield [`${layout.label}, with keys in alphabetical order`, print(sorted, layout, ESCAPINGS[0]!)];
}

function* formEdits(text: string): Generator<[string, string]> {
  if (/^[^\s={}"]+=[^\s"{}]*$/.test(text)) {
    yield ["form fields decoded and encoded again (URLSearchParams style)", new URLSearchParams(text).toString()];
    yield ["spaces written as + instead of %20", text.replace(/%20/g, "+")];
    yield ["spaces written as %20 instead of +", text.replace(/\+/g, "%20")];
    yield ["percent escapes in lower case", text.replace(/%[0-9A-Fa-f]{2}/g, (m) => m.toLowerCase())];
    yield ["percent escapes in upper case", text.replace(/%[0-9A-Fa-f]{2}/g, (m) => m.toUpperCase())];
    try {
      yield ["percent escapes decoded", decodeURIComponent(text.replace(/\+/g, " "))];
    } catch {
      /* not decodable */
    }
    const payload = new URLSearchParams(text).get("payload");
    if (payload !== null) yield ["only the decoded payload field", payload];
    yield ["the form fields turned into JSON", JSON.stringify(Object.fromEntries(new URLSearchParams(text)))];
  } else if (tokenize(text)) {
    yield ["the JSON sent as a form field named payload", new URLSearchParams({ payload: text }).toString()];
    try {
      yield ["the JSON sent as a form field named payload, spaces as %20", `payload=${encodeURIComponent(text)}`];
    } catch {
      /* lone surrogate */
    }
  }
}

const CP1252 = "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ";

function undoLatin1(text: string): Bytes | undefined {
  const out: number[] = [];
  for (const ch of text) {
    const code = ch.codePointAt(0)!;
    const at = CP1252.indexOf(ch);
    if (at >= 0) out.push(0x80 + at);
    else if (code <= 255) out.push(code);
    else return undefined;
  }
  const bytes = new Uint8Array(out);
  return decodeUtf8(bytes) === undefined ? undefined : bytes;
}

function utf16le(text: string): Bytes {
  const out = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    out[i * 2] = text.charCodeAt(i) & 255;
    out[i * 2 + 1] = text.charCodeAt(i) >> 8;
  }
  return out;
}

/** The key the scheme makes from the secret. Undefined when the scheme wants base64 and the secret is not base64. */
export function decodedKey(secret: string): Bytes | undefined {
  const text = secret.trim().replace(/^whsec_/, "");
  return text ? fromBase64(text) : undefined;
}

/** The checksum of every form the body may have had. */
export function checksumVariants(body: Bytes, direction: Direction): Variant<Bytes>[] {
  const out = new ByteVariants();
  for (const v of bodyVariants(body, direction)) out.add(crc32(v.value), ...v.changes);
  return out.list;
}

export function keyFor(scheme: Scheme, secret: string): Bytes {
  return (scheme.secretKey === "base64" && decodedKey(secret)) || utf8(secret);
}

export function secretVariants(secret: string, direction: Direction, scheme?: Scheme): Variant<Bytes>[] {
  if (scheme?.publicKey) return keyVariants(secret, scheme.publicKey);
  const out = new ByteVariants();
  const one = (id: CauseId, label: string, value: Bytes | undefined) => out.add(value, { id, label });
  const trimmed = secret.trim();
  const based = scheme?.secretKey === "base64";
  /** The key a piece of secret text stands for under this scheme. */
  const key = (text: string): Bytes | undefined => (based ? decodedKey(text) : utf8(text));
  if (based) {
    out.add(keyFor(scheme!, secret));
    one("secret-decoding", "the whole secret used as text, without decoding it from base64", utf8(trimmed));
    one("secret-decoding", "the whole secret used as text, without decoding it from base64", utf8(secret));
    if (trimmed.startsWith("whsec_")) one("secret-decoding", "the part after whsec_ used as text, without decoding it from base64", utf8(trimmed.slice(6)));
  } else out.add(utf8(secret));
  one("secret-whitespace", "whitespace around the secret removed", key(trimmed));
  one("secret-whitespace", "all whitespace inside the secret removed", key(secret.replace(/\s+/g, "")));
  one("secret-whitespace", "a newline at the end of the secret", key(`${secret}\n`));
  one("secret-whitespace", "a CRLF at the end of the secret", key(`${secret}\r\n`));
  one("secret-whitespace", "a space at the end of the secret", key(`${secret} `));
  one("secret-whitespace", "a space at the start of the secret", key(` ${secret}`));

  const unquoted = /^(["'`])([\s\S]*)\1$/.exec(trimmed)?.[2];
  if (unquoted !== undefined) one("secret-quotes", "the quotes around the secret removed", key(unquoted));
  one("secret-quotes", "double quotes around the secret", key(`"${secret}"`));
  one("secret-quotes", "single quotes around the secret", key(`'${secret}'`));

  const assignment = /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(["']?)([\s\S]+)\1$/.exec(trimmed)?.[2];
  if (assignment) one("secret-prefix", "the variable name in front of the secret removed", key(assignment));
  const bare = trimmed.replace(/^whsec_/, "");
  if (bare !== trimmed) one("secret-prefix", "the whsec_ prefix removed", key(bare));
  else one("secret-prefix", "whsec_ added in front of the secret", key(`whsec_${trimmed}`));

  if (!based) one("secret-decoding", "the secret decoded from base64", fromBase64(bare) ?? fromBase64(padded(bare)));
  one("secret-decoding", "the secret decoded from hex", fromHex(bare));
  one("secret-decoding", "the secret encoded as base64", utf8(toBase64(utf8(secret))));

  one("secret-missing", "an empty secret", new Uint8Array());
  if (direction === "computed")
    for (const missing of ["undefined", "null", "None"]) one("secret-missing", `the text ${missing} as the secret`, utf8(missing));
  return out.list;
}

const padded = (text: string) => text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);

export interface Values {
  timestamp?: string;
  id?: string;
  url?: string;
  endpoint?: string;
}

/**
 * The text before and after the body. Undefined when the template needs a value
 * that is not known. The template is split first, so text inside a value is
 * never read as a placeholder.
 */
export function fillTemplate(template: string, values: Values): [string, string] | undefined {
  const sides: string[] = [];
  for (const side of template.split(/\{body\}|\{params\}|\{crc32\}/)) {
    let out = "";
    for (const piece of side.split(/(\{timestamp\}|\{id\}|\{url\}|\{endpoint\})/)) {
      const name = /^\{(timestamp|id|url|endpoint)\}$/.exec(piece)?.[1] as keyof Values | undefined;
      const value = name ? values[name] : piece;
      if (name && !value) return undefined;
      out += value;
    }
    sides.push(out);
  }
  return [sides[0] ?? "", sides[1] ?? ""];
}

export interface Address {
  url: string;
  /** Host names found in the request headers. */
  hosts: { name: string; value: string }[];
  /** The address with the hash of the body added, when the one given lacks it. */
  hashed?: string;
}

export interface Message {
  before: Bytes;
  after: Bytes;
  changes: Change[];
}

export function messageVariants(
  scheme: Scheme,
  timestamp: string | undefined,
  body: Bytes,
  suppliedTimestamp?: string,
  id?: string,
  address?: Address,
  endpoint?: string,
): { standard: Message[]; window: Message[] } {
  const standard: Message[] = [];
  const seen = new Set<string>();
  const fill = (template: string, t: string | undefined, url = address?.url) => fillTemplate(template, { timestamp: t, id, url, endpoint });
  const add = (template: string, t: string | undefined, changes: Change[], url?: string) => {
    const filled = fill(template, t, url);
    const key = filled?.join("{body}");
    if (!filled || seen.has(key!)) return;
    seen.add(key!);
    standard.push({ before: utf8(filled[0]), after: utf8(filled[1]), changes });
  };

  add(scheme.template, timestamp, []);
  const timed = scheme.template.includes("{timestamp}");
  const change = (id: CauseId, label: string): Change[] => [{ id, label }];

  if (address && scheme.template.includes("{url}"))
    for (const url of address.hashed ? [address.hashed, address.url] : [address.url]) {
      const hashed = url === address.hashed ? "the bodySHA256 part added to the query string" : "";
      if (hashed) add(scheme.template, timestamp, change("address", `${hashed}: ${url}`), url);
      for (const v of addressVariants(url, address.hosts)) add(scheme.template, timestamp, change("address", `${hashed ? `${hashed}, ` : ""}${v.label}: ${v.url}`), v.url);
    }

  const window: Message[] = [];
  if (timed) {
    const times: [string, string][] = [];
    if (suppliedTimestamp) times.push([suppliedTimestamp, "the timestamp given separately"]);
    if (timestamp && /^\d+$/.test(timestamp)) {
      times.push([`${timestamp}000`, "the timestamp in milliseconds"]);
      if (timestamp.length > 10) times.push([timestamp.slice(0, -3), "the timestamp in whole seconds"]);
    }
    const json = parsed(decodeUtf8(body) ?? "");
    if (json && typeof json === "object") {
      for (const key of ["created", "created_at", "event_time", "timestamp"]) {
        const value = (json as Record<string, unknown>)[key];
        if (typeof value === "number" || typeof value === "string") times.push([String(value), `the "${key}" value from the body as the timestamp`]);
      }
    }
    for (const [t, label] of times) add(scheme.template, t, change("timestamp-value", label));

    if (timestamp && /^\d{9,11}$/.test(timestamp)) {
      const centre = Number(timestamp);
      for (let d = 1; d <= 300; d++) {
        for (const off of [d, -d]) {
          const filled = fill(scheme.template, String(centre + off));
          if (!filled) continue;
          const [before, after] = [utf8(filled[0]), utf8(filled[1])];
          const label = `the timestamp ${centre + off}, ${d} second${d === 1 ? "" : "s"} ${off > 0 ? "later" : "earlier"} than the one in the request`;
          window.push({ before, after, changes: change("timestamp-value", label) });
        }
      }
    }
  }

  if (scheme.template.includes("{crc32}")) {
    add("{id}|{timestamp}|{crc32}", timestamp, change("message-format", "the webhook id left out of the message"));
    return { standard, window };
  }
  if (scheme.template.includes("{endpoint}")) add("{id}.{timestamp}.{body}", timestamp, change("message-format", "the endpoint id left out, so the message is {id}.{timestamp}.{body}"));
  add("{body}", timestamp, change("message-format", scheme.template.includes("{params}") ? "only the form fields signed, without the address" : scheme.template.includes("{url}") ? "only the body signed, without the address" : "only the body signed, without the timestamp"));
  if (scheme.template.includes("{id}")) add("{timestamp}.{body}", timestamp, change("message-format", "the message id left out, so the message is {timestamp}.{body}"));
  const others = ["{timestamp}.{body}", "{timestamp}{body}", "{timestamp}:{body}", "v0:{timestamp}:{body}", "{body}{timestamp}", "{body}.{timestamp}", "{id}.{timestamp}.{body}", "{id}{timestamp}{body}", "{timestamp}.{id}.{body}"];
  for (const template of others) add(template, timestamp, change("message-format", `the message built as ${template}`));
  return { standard, window };
}

export interface Target {
  algorithm: Algorithm;
  digest: Bytes;
  changes: Change[];
  text: string;
}

const PREFIXES = ["sha256=", "sha1=", "sha512=", "sha384=", "v0=", "v1="];

/** Every way to read a piece of signature text as a digest. */
export function readSignature(raw: string, scheme: Scheme, given: Change[] = []): Target[] {
  if (scheme.publicKey) return readPublicSignature(raw, scheme, given);
  let text = raw.trim();
  const changes = [...given];
  const quoted = /^(["'])(.*)\1$/.exec(text);
  if (quoted) {
    text = quoted[2]!;
    changes.push({ id: "signature-part", label: "the quotes around the signature removed" });
  }
  if (scheme.prefix && text.startsWith(scheme.prefix)) text = text.slice(scheme.prefix.length);
  else {
    const other = PREFIXES.find((p) => text.toLowerCase().startsWith(p));
    if (other) {
      text = text.slice(other.length);
      changes.push({ id: "signature-part", label: `the ${other} in front of the signature removed` });
    } else if (scheme.prefix) {
      changes.push({ id: "signature-part", label: `${scheme.prefix} missing in front of the signature` });
    }
  }
  const out: Target[] = [];
  const push = (digest: Bytes | undefined, ...extra: Change[]) => {
    if (!digest) return;
    const lengths = (Object.keys(DIGEST_LENGTH) as Algorithm[]).filter((a) => DIGEST_LENGTH[a] === digest.length);
    for (const algorithm of lengths) {
      const wrong: Change[] =
        algorithm === scheme.algorithm ? [] : [{ id: "algorithm", label: `HMAC-${algorithm.toUpperCase()} instead of HMAC-${scheme.algorithm.toUpperCase()}` }];
      out.push({ algorithm, digest, changes: [...changes, ...extra, ...wrong], text: raw.trim() });
    }
  };
  const encodingChange = (found: string): Change[] =>
    found === scheme.encoding ? [] : [{ id: "signature-encoding", label: `the signature is written in ${found}, not ${scheme.encoding}` }];

  const hex = fromHex(text);
  if (hex) push(hex, ...encodingChange("hex"), ...(/[A-F]/.test(text) ? [{ id: "signature-case" as const, label: "the hex digits are in upper case" }] : []));

  const strict = fromBase64(text);
  push(strict, ...encodingChange("base64"));
  if (!strict) {
    const repaired = fromBase64(padded(text.replace(/ /g, "+").replace(/=+$/, "")));
    push(repaired, ...encodingChange("base64"), {
      id: "signature-encoding",
      label: "the base64 text was altered (URL-safe alphabet, lost padding, or + turned into a space)",
    });
  }
  const twice = strict && decodeUtf8(strict);
  if (twice) push(fromHex(twice), { id: "signature-encoding", label: "the hex text was encoded again as base64" });
  return out;
}
