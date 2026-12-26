export type Bytes = Uint8Array;

const encoder = new TextEncoder();

export const utf8 = (text: string): Bytes => encoder.encode(text);

/** Returns undefined when the bytes are not valid UTF-8. Keeps a byte order mark. */
export function decodeUtf8(bytes: Bytes): string | undefined {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

export function latin1ToString(bytes: Bytes): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return out;
}

/** Returns undefined when a character does not fit in one byte. */
export function stringToLatin1(text: string): Bytes | undefined {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 255) return undefined;
    out[i] = code;
  }
  return out;
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function toHex(bytes: Bytes): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function fromHex(text: string): Bytes | undefined {
  if (text.length === 0 || text.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(text)) return undefined;
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export const toBase64 = (bytes: Bytes): string => btoa(latin1ToString(bytes));

/** Strict standard base64: right alphabet, right padding, no stray bits. */
export function fromBase64(text: string): Bytes | undefined {
  if (text.length === 0 || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return undefined;
  try {
    const bytes = stringToLatin1(atob(text))!;
    return toBase64(bytes) === text ? bytes : undefined;
  } catch {
    return undefined;
  }
}

/** Shows bytes as text with every invisible or non-text byte spelled out. */
export function visible(bytes: Bytes, limit = Infinity): string {
  const cut = bytes.length > limit ? bytes.subarray(0, limit) : bytes;
  const text = decodeUtf8(cut);
  let out = "";
  if (text === undefined) {
    for (const b of cut) out += b === 0x5c ? "\\\\" : b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : escapeByte(b);
  } else {
    for (const ch of text) {
      const code = ch.codePointAt(0)!;
      if (ch === "\\") out += "\\\\";
      else if (code < 0x20 || code === 0x7f) out += escapeByte(code);
      else if ((code >= 0x80 && code < 0xa1) || (code >= 0x200b && code <= 0x200f) || (code >= 0x2028 && code <= 0x202e) || code === 0xfeff)
        out += `\\u${code.toString(16).padStart(4, "0")}`;
      else out += ch;
    }
  }
  return bytes.length > limit ? `${out}… (${bytes.length - limit} more bytes)` : out;
}

function escapeByte(b: number): string {
  if (b === 0x0a) return "\\n";
  if (b === 0x0d) return "\\r";
  if (b === 0x09) return "\\t";
  return `\\x${b.toString(16).padStart(2, "0")}`;
}

export function firstDifference(a: Bytes, b: Bytes): number | undefined {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return i;
  return a.length === b.length ? undefined : n;
}
