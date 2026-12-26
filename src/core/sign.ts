import { type Bytes, concat, toBase64, toHex, utf8 } from "./bytes.js";
import { Hmac } from "./hmac.js";
import type { Scheme } from "./schemes.js";

/** Makes the headers a provider would send. Used to replay a saved request with a fresh timestamp. */
export async function sign(scheme: Scheme, secret: string, body: Bytes, now = Math.floor(Date.now() / 1000)): Promise<Record<string, string>> {
  const [before = "", after = ""] = scheme.template.replaceAll("{timestamp}", String(now)).split("{body}");
  const digest = await new Hmac(utf8(secret)).digest(scheme.algorithm, concat(utf8(before), body, utf8(after)));
  const text = scheme.prefix + (scheme.encoding === "hex" ? toHex(digest) : toBase64(digest));
  if (scheme.id === "stripe") return { [scheme.signatureHeader]: `t=${now},v1=${text}` };
  const headers: Record<string, string> = { [scheme.signatureHeader]: text };
  if (scheme.template.includes("{timestamp}")) headers[scheme.timestampHeader ?? "x-timestamp"] = String(now);
  return headers;
}
