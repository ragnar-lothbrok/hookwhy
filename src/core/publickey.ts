import { type Bytes, concat, fromBase64, fromHex, utf8 } from "./bytes.js";
import { sha256 } from "./hmac.js";
import type { Change, Target, Variant } from "./variants.js";
import type { PublicKeyKind, Scheme } from "./schemes.js";

/**
 * Senders that sign with a private key and give out the public one. There is no digest to
 * compare, so each possible message is checked against the signature that arrived.
 */
type Source = Uint8Array<ArrayBuffer>;
const P256 = { name: "ECDSA", namedCurve: "P-256" } as const;
const RSA = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

/** One element of a DER structure: where its content starts and where it ends. */
function der(bytes: Bytes, at: number): { tag: number; start: number; end: number } | undefined {
  const tag = bytes[at];
  let length = bytes[at + 1];
  if (tag === undefined || length === undefined) return undefined;
  let start = at + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (!count || count > 3) return undefined;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (bytes[start++] ?? 0);
  }
  const end = start + length;
  return end <= bytes.length ? { tag, start, end } : undefined;
}

function children(bytes: Bytes, at: number): { at: number; tag: number; start: number; end: number }[] {
  const outer = der(bytes, at);
  const out: { at: number; tag: number; start: number; end: number }[] = [];
  for (let next = outer?.start ?? 0; outer && next < outer.end; ) {
    const child = der(bytes, next);
    if (!child || child.end > outer.end) return [];
    out.push({ at: next, ...child });
    next = child.end;
  }
  return out;
}

/** The public key inside an X.509 certificate. The certificate itself is not checked. */
export function keyInCertificate(certificate: Bytes): Bytes | undefined {
  const body = children(certificate, 0)[0];
  if (body?.tag !== 0x30) return undefined;
  const fields = children(certificate, body.at);
  // [0] version is optional. Then: serial, algorithm, issuer, validity, subject, public key.
  const key = fields[fields[0]?.tag === 0xa0 ? 6 : 5];
  return key?.tag === 0x30 && children(certificate, key.at).length === 2 ? certificate.subarray(key.at, key.end) : undefined;
}

/** An ECDSA signature in DER turned into the two 32-byte numbers that Web Crypto takes. */
export function fromDerSignature(signature: Bytes): Bytes | undefined {
  const parts = children(signature, 0);
  if (signature[0] !== 0x30 || parts.length !== 2 || der(signature, 0)!.end !== signature.length) return undefined;
  const numbers = parts.map(({ tag, start, end }) => {
    let number = signature.subarray(start, end);
    while (number.length > 32 && number[0] === 0) number = number.subarray(1);
    return tag === 0x02 && number.length <= 32 ? concat(new Uint8Array(32 - number.length), number) : undefined;
  });
  return numbers[0] && numbers[1] ? concat(numbers[0], numbers[1]) : undefined;
}

/** The bytes of a key as the sender shows it, or undefined when the text is not such a key. */
function keyBytes(text: string, kind: PublicKeyKind): Bytes | undefined {
  const pem = /-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/.exec(text);
  const bytes = pem ? fromBase64(pem[2]!.replace(/\s+/g, "")) : fromHex(text) ?? fromBase64(text.replace(/^whpk_/, ""));
  if (!bytes) return undefined;
  const key = pem?.[1] === "CERTIFICATE" ? keyInCertificate(bytes) : bytes;
  if (!key) return undefined;
  if (kind === "ed25519") return key.length === 32 ? key : key.length === 44 && key[0] === 0x30 ? key.subarray(12) : undefined;
  if (key[0] !== 0x30) return undefined;
  // A P-256 key in this form is always 91 bytes. An RSA key is much longer.
  return (kind === "p256") === (key.length === 91) ? key : undefined;
}

export const isPublicKey = (text: string, kind: PublicKeyKind): boolean => keyVariants(text, kind).length > 0;

/** The key as given, and with the usual copying mistakes undone. */
export function keyVariants(text: string, kind: PublicKeyKind): Variant<Bytes>[] {
  const out: Variant<Bytes>[] = [];
  const add = (value: string | undefined, ...changes: Change[]) => {
    const bytes = value === undefined ? undefined : keyBytes(value, kind);
    if (bytes && !out.length) out.push({ value: bytes, changes, also: [] });
  };
  // A file with a key in it ends in a newline, and that does no harm.
  const trimmed = text.trim();
  if (trimmed.startsWith("-----BEGIN")) add(trimmed);
  add(text);
  add(trimmed, { id: "secret-whitespace", label: "whitespace around the public key removed" });
  add(text.replace(/\s+/g, ""), { id: "secret-whitespace", label: "all whitespace inside the public key removed" });
  add(/^(["'`])([\s\S]*)\1$/.exec(trimmed)?.[2], { id: "secret-quotes", label: "the quotes around the public key removed" });
  // Keys kept on one line in an environment variable often have \n written out.
  add(trimmed.replace(/^["']|["']$/g, "").replace(/\\n/g, "\n"), { id: "secret-decoding", label: "each \\n in the key turned into a real line break" });
  add(/^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(["']?)([\s\S]+)\1$/.exec(trimmed)?.[2], { id: "secret-prefix", label: "the variable name in front of the public key removed" });
  return out;
}

/** Every way to read a piece of text as a signature of this kind. */
export function readPublicSignature(raw: string, scheme: Scheme, given: Change[]): Target[] {
  const kind = scheme.publicKey!;
  const changes = [...given];
  let text = raw.trim();
  const quoted = /^(["'])(.*)\1$/.exec(text);
  if (quoted) {
    text = quoted[2]!;
    changes.push({ id: "signature-part", label: "the quotes around the signature removed" });
  }
  const read = (bytes: Bytes | undefined) => (kind === "p256" ? bytes && fromDerSignature(bytes) : kind === "ed25519" ? (bytes?.length === 64 ? bytes : undefined) : bytes && bytes.length >= 128 ? bytes : undefined);
  const hex = read(fromHex(text));
  const base64 = read(fromBase64(text));
  const loose = text.replace(/ /g, "+").replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const repaired = base64 ? undefined : read(fromBase64(loose + "=".repeat((4 - (loose.length % 4)) % 4)));
  const digest = hex ?? base64 ?? repaired;
  if (!digest) return [];
  const found = hex ? "hex" : "base64";
  if (found !== scheme.encoding) changes.push({ id: "signature-encoding", label: `the signature is written in ${found}, not ${scheme.encoding}` });
  if (repaired) changes.push({ id: "signature-encoding", label: "the base64 text was altered (URL-safe alphabet, lost padding, or + turned into a space)" });
  return [{ algorithm: scheme.algorithm, digest, changes, text: raw.trim() }];
}

export class Verifier {
  private key: Promise<CryptoKey> | undefined;

  constructor(private readonly kind: PublicKeyKind, private readonly bytes: Bytes, private readonly hashFirst = false) {}

  async matches(message: Bytes, signature: Bytes): Promise<boolean> {
    this.key ??= this.load();
    const key = await this.key;
    const signed = this.hashFirst ? await sha256(message) : message;
    const how = this.kind === "ed25519" ? "Ed25519" : this.kind === "p256" ? { name: "ECDSA", hash: "SHA-256" } : RSA.name;
    return crypto.subtle.verify(how, key, signature as Source, signed as Source);
  }

  private async load(): Promise<CryptoKey> {
    const how = this.kind === "ed25519" ? "Ed25519" : this.kind === "p256" ? P256 : RSA;
    try {
      return await crypto.subtle.importKey(this.kind === "ed25519" ? "raw" : "spki", this.bytes as Source, how, false, ["verify"]);
    } catch (error) {
      if ((error as Error).name === "NotSupportedError") throw new Error("This browser cannot check Ed25519 signatures yet. Use a newer one, or the command line tool.");
      throw new Error("The public key cannot be used. It may be cut short or damaged.");
    }
  }
}

const CRC = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  return c;
});

/** CRC-32 as a decimal number, which PayPal signs in place of the body. */
export function crc32(body: Bytes): Bytes {
  let c = 0xffffffff;
  for (const b of body) c = (c >>> 8) ^ CRC[(c ^ b) & 0xff]!;
  return utf8(String((c ^ 0xffffffff) >>> 0));
}
