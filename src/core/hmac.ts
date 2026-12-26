import type { Bytes } from "./bytes.js";

export type Algorithm = "sha1" | "sha256" | "sha384" | "sha512";

export const DIGEST_LENGTH: Record<Algorithm, number> = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };

const WEB_NAME: Record<Algorithm, string> = { sha1: "SHA-1", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" };

// Web Crypto is present in browsers and in Node, so one implementation serves both.
type Source = Uint8Array<ArrayBuffer>;

export class Hmac {
  private readonly keys = new Map<string, Promise<CryptoKey>>();

  constructor(private readonly secret: Bytes) {}

  async digest(algorithm: Algorithm, message: Bytes): Promise<Bytes> {
    let key = this.keys.get(algorithm);
    if (!key) {
      // Web Crypto refuses an empty key. HMAC pads keys with zero bytes, so one
      // zero byte is the same key as an empty one.
      const raw = this.secret.length === 0 ? new Uint8Array(1) : this.secret;
      key = crypto.subtle.importKey("raw", raw as Source, { name: "HMAC", hash: WEB_NAME[algorithm] }, false, ["sign"]);
      this.keys.set(algorithm, key);
    }
    return new Uint8Array(await crypto.subtle.sign("HMAC", await key, message as Source));
  }
}

export async function sha256(message: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", message as Source));
}
