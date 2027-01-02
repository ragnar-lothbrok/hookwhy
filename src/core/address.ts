import { type Bytes, decodeUtf8, latin1ToString, toHex } from "./bytes.js";
import { sha256 } from "./hmac.js";

/** An address split without changing a character of it. */
interface Parts {
  scheme: string;
  user: string;
  host: string;
  port: string;
  path: string;
  query: string;
}

function split(url: string): Parts | undefined {
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?/i.exec(url);
  if (!m) return undefined;
  const at = m[2]!.lastIndexOf("@");
  const place = m[2]!.slice(at + 1);
  const port = /:\d*$/.exec(place)?.[0] ?? "";
  return { scheme: m[1]!, user: m[2]!.slice(0, at + 1), host: place.slice(0, place.length - port.length), port, path: m[3]!, query: m[4] ?? "" };
}

const join = (p: Parts) => `${p.scheme}://${p.user}${p.host}${p.port}${p.path}${p.query}`;

/** Every address that one or more usual mistakes turn this one into. `hosts` are other host names seen in the request. */
export function addressVariants(url: string, hosts: { name: string; value: string }[] = []): { url: string; label: string }[] {
  const start = split(url);
  if (!start) return [];
  type Edit = { label: string; parts: Parts };
  let all: Edit[] = [{ label: "", parts: start }];
  // Each step keeps what is there and adds its own changes, so mistakes can come together.
  const step = (edits: (p: Parts) => [string, Partial<Parts>][]) => {
    const more = all.flatMap(({ label, parts }) =>
      edits(parts).map(([text, change]) => ({ label: label ? `${label}, ${text}` : text, parts: { ...parts, ...change } })),
    );
    all = [...all, ...more];
  };
  step((p) => (p.scheme.toLowerCase() === "http" ? [["https instead of http", { scheme: "https" }]] : p.scheme.toLowerCase() === "https" ? [["http instead of https", { scheme: "http" }]] : []));
  step((p) => hosts.flatMap(({ name, value }): [string, Partial<Parts>][] => {
    const other = split(`http://${value}`);
    return other && other.host + other.port !== p.host + p.port ? [[`the host ${value} from the ${name} header`, { host: other.host, port: other.port }]] : [];
  }));
  step((p) => (p.port ? [[`the port ${p.port.slice(1)} removed`, { port: "" }]] : [[`the port ${p.scheme.toLowerCase() === "http" ? 80 : 443} added`, { port: p.scheme.toLowerCase() === "http" ? ":80" : ":443" }]]));
  step((p) => (p.path.endsWith("/") ? [["the slash at the end of the path removed", { path: p.path.slice(0, -1) }]] : [["a slash added at the end of the path", { path: `${p.path}/` }]]));
  step((p) => (p.query ? [["the query string removed", { query: "" }]] : []));
  // These are rare, so they are tried on the address as given only.
  const alone: Edit[] = [];
  if (start.user) alone.push({ label: "the user name and password removed", parts: { ...start, user: "" } });
  if (start.host !== start.host.toLowerCase()) alone.push({ label: "the host in lower case", parts: { ...start, host: start.host.toLowerCase() } });
  alone.push(start.host.startsWith("www.") ? { label: "www. removed", parts: { ...start, host: start.host.slice(4) } } : { label: "www. added", parts: { ...start, host: `www.${start.host}` } });
  const out = [...all.slice(1), ...alone].map(({ label, parts }) => ({ url: join(parts), label }));
  try {
    out.push({ url: join({ ...start, path: decodeURI(start.path), query: decodeURIComponent(start.query) }), label: "percent escapes decoded" });
  } catch {
    /* not decodable */
  }
  if (URL.canParse(url)) out.push({ url: new URL(url).href, label: "the address normalised, as new URL() does" });
  if (start.query) out.push({ url: join({ ...start, query: `?${new URLSearchParams(start.query)}` }), label: "the query string decoded and encoded again" });
  // Fewer changes first, so the simplest one is the one named.
  const seen = new Set([url]);
  return out
    .sort((a, b) => a.label.split(", ").length - b.label.split(", ").length)
    .filter((v) => !seen.has(v.url) && seen.add(v.url));
}

/** Form fields the way Twilio adds them to the address: by name, each name followed by its value, repeats once. */
export function joinFields(fields: Iterable<[string, string]>): string {
  const byName = new Map<string, Set<string>>();
  for (const [name, value] of fields) {
    if (!byName.has(name)) byName.set(name, new Set());
    byName.get(name)!.add(value);
  }
  return [...byName.keys()].sort().map((name) => [...byName.get(name)!].sort().map((value) => name + value).join("")).join("");
}

export const formFields = (body: Bytes): [string, string][] => [...new URLSearchParams(decodeUtf8(body) ?? latin1ToString(body))];

/** The hash of a JSON body that Twilio puts in the address, or undefined when there is none. */
export function bodyHashIn(url: string): string | undefined {
  const query = split(url)?.query;
  return query ? (new URLSearchParams(query).get("bodySHA256") ?? undefined) : undefined;
}

/** Whether the body is form fields. Twilio marks a JSON body by putting its hash in the address. */
export function isForm(body: Bytes, url: string, contentType = ""): boolean {
  if (bodyHashIn(url) !== undefined || /json/i.test(contentType)) return false;
  if (/form/i.test(contentType)) return true;
  return !/^\s*[{[]/.test(latin1ToString(body.subarray(0, 64)));
}

/** The address with the hash of this body added, the way Twilio calls it for a JSON body. */
export const withBodyHash = (url: string, hash: string): string => {
  const p = split(url);
  return p ? join({ ...p, query: `${p.query && p.query !== "?" ? `${p.query}&` : "?"}bodySHA256=${hash}` }) : url;
};

export const hashOf = async (body: Bytes): Promise<string> => toHex(await sha256(body));

/**
 * The public address of a saved request, worked out from its headers. A guess:
 * proxies and tunnels may hide the address the sender used.
 */
export function guessUrl(headers: Record<string, string>, path: string): string | undefined {
  const get = (name: string) => Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1].split(",")[0]!.trim();
  const host = get("x-forwarded-host") || get("host");
  return host ? `${get("x-forwarded-proto") || "https"}://${host}${path}` : undefined;
}
