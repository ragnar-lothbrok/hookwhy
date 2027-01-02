import { type Bytes, concat, toBase64, toHex, utf8 } from "./bytes.js";
import { Hmac } from "./hmac.js";
import type { Scheme } from "./schemes.js";
import { isForm } from "./address.js";
import { fillTemplate, keyFor, paramVariants } from "./variants.js";

/**
 * Makes the headers a provider would send. Used to replay a saved request with a fresh timestamp.
 * `id` is the message id and `url` the address, for schemes that sign them.
 */
export async function sign(scheme: Scheme, secret: string, body: Bytes, now = Math.floor(Date.now() / 1000), id = "msg_hookwhy", url = ""): Promise<Record<string, string>> {
  if (scheme.publicKey) throw new Error(`${scheme.name} signs with a private key that only it has, so this tool cannot sign for it.`);
  const time = String(scheme.milliseconds ? now * 1000 : now);
  const filled = fillTemplate(scheme.template, { timestamp: time, id, url });
  if (!filled) throw new Error(`${scheme.name} signs the address with the request, so the address is needed.`);
  const [before, after] = filled;
  const signed = scheme.template.includes("{params}") ? paramVariants(body, "received", !isForm(body, url))[0]!.value : body;
  const digest = await new Hmac(keyFor(scheme, secret)).digest(scheme.algorithm, concat(utf8(before), signed, utf8(after)));
  const text = scheme.prefix + (scheme.encoding === "hex" ? toHex(digest) : toBase64(digest));
  const layout = scheme.layout;
  if (layout?.kind === "pairs") return { [scheme.signatureHeader]: `${layout.timestamp}=${time}${layout.separator}${layout.signature}=${text}` };
  const headers: Record<string, string> = { [scheme.signatureHeader]: layout ? `${layout.version},${text}` : text };
  if (scheme.template.includes("{timestamp}")) headers[scheme.timestampHeader ?? "x-timestamp"] = time;
  if (scheme.template.includes("{id}")) headers[scheme.idHeader ?? "x-id"] = id;
  return headers;
}
