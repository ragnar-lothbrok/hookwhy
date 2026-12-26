import { type LookupAddress, lookup as dnsLookup } from "node:dns";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import type { Capture } from "./capture.js";

const loopback = new BlockList();
loopback.addSubnet("127.0.0.0", 8, "ipv4");
loopback.addAddress("::1", "ipv6");

export const isLoopback = (address: string): boolean => {
  const family = isIP(address);
  return family !== 0 && loopback.check(address, family === 4 ? "ipv4" : "ipv6");
};

const localhost = ((_name: string, _options: object, done: (error: null, addresses: LookupAddress[]) => void) =>
  done(null, [{ address: "127.0.0.1", family: 4 }, { address: "::1", family: 6 }])) as unknown as typeof dnsLookup;

const refuse = (host: string) =>
  new Error(`${host} is not an address on this computer. Replaying sends the saved request, with its headers, to that server. Add --allow-remote if you mean to do that.`);

// Tied to the original connection, or worked out again for the new one.
const SKIP = new Set(["host", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "te", "trailer", "expect", "proxy-connection", "proxy-authorization"]);

export interface ReplayOptions {
  allowRemote: boolean;
  replaceHeaders?: Record<string, string>;
  timeoutMs?: number;
  /** Name lookup, replaced in tests. */
  resolve?: typeof dnsLookup;
}

export interface ReplayResult {
  status: number;
  body: string;
}

/** Sends the exact saved bytes. Redirects are not followed. */
export function replay(capture: Capture, to: string, options: ReplayOptions): Promise<ReplayResult> {
  const url = new URL(to);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("The replay address must start with http:// or https://.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (!options.allowRemote && isIP(host) && !isLoopback(host)) throw refuse(host);

  // Check the address that is really connected to, not just the name.
  const lookup: LookupFunction = (name, opts, callback) => {
    // RFC 6761: localhost always means this computer, so no lookup is needed. It can be slow.
    const find = options.resolve ?? (name.toLowerCase() === "localhost" ? localhost : dnsLookup);
    find(name, { ...opts, all: true }, (error, addresses) => {
      if (error) return callback(error, "", 0);
      const allowed = options.allowRemote ? addresses : addresses.filter((a) => isLoopback(a.address));
      if (!allowed.length || (!options.allowRemote && allowed.length !== addresses.length)) return callback(refuse(name), "", 0);
      if (opts.all) (callback as unknown as (e: null, a: typeof allowed) => void)(null, allowed);
      else callback(null, allowed[0]!.address, allowed[0]!.family);
    });
  };

  const replace = new Map(Object.entries(options.replaceHeaders ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const body = Buffer.from(capture.bodyBase64, "base64");
  const headers: string[] = ["Host", url.host];
  for (const [name, value] of capture.headers) {
    if (!SKIP.has(name.toLowerCase()) && !replace.has(name.toLowerCase())) headers.push(name, value);
  }
  for (const [name, value] of replace) headers.push(name, value);
  headers.push("Content-Length", String(body.length), "Connection", "close");

  return new Promise((resolve, reject) => {
    const send = url.protocol === "https:" ? httpsRequest : httpRequest;
    const req = send(url, { method: capture.method, headers, lookup, agent: false }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        if (size < 65536) chunks.push(chunk);
        size += chunk.length;
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8").slice(0, 2000) }));
      res.on("error", reject);
    });
    req.setTimeout(options.timeoutMs ?? 30000, () => req.destroy(new Error("No answer within 30 seconds.")));
    req.on("error", reject);
    req.end(body);
  });
}
