import { type Bytes, concat, toBase64, toHex, utf8 } from "./bytes.js";
import { Hmac } from "./hmac.js";
import type { Scheme } from "./schemes.js";
import { fillTemplate, keyFor } from "./variants.js";

/**
 * Makes the headers a provider would send. Used to replay a saved request with a fresh timestamp.
 * `id` is the message id, for schemes that sign it.
 */
export async function sign(scheme: Scheme, secret: string, body: Bytes, now = Math.floor(Date.now() / 1000), id = "msg_hookwhy"): Promise<Record<string, string>> {
  const [before, after] = fillTemplate(scheme.template, String(now), id)!;
  const digest = await new Hmac(keyFor(scheme, secret)).digest(scheme.algorithm, concat(utf8(before), body, utf8(after)));
  const text = scheme.prefix + (scheme.encoding === "hex" ? toHex(digest) : toBase64(digest));
  const layout = scheme.layout;
  if (layout?.kind === "pairs") return { [scheme.signatureHeader]: `${layout.timestamp}=${now}${layout.separator}${layout.signature}=${text}` };
  const headers: Record<string, string> = { [scheme.signatureHeader]: layout ? `${layout.version},${text}` : text };
  if (scheme.template.includes("{timestamp}")) headers[scheme.timestampHeader ?? "x-timestamp"] = String(now);
  if (scheme.template.includes("{id}")) headers[scheme.idHeader ?? "x-id"] = id;
  return headers;
}
