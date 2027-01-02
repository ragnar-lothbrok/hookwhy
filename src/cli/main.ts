#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  compare, detectScheme, explain, FRAMEWORKS, type Framework, type GenericOptions, guessUrl, parseRequest, resolveScheme, SCHEMES, type Scheme, schemeFor, type SchemeId, sign, snippet, toBase64,
} from "../core/index.js";
import { type Capture, headerMap, listCaptures, loadCapture } from "./capture.js";
import { listen } from "./listen.js";
import { printComparison, printReport } from "./print.js";
import { isLoopback, replay } from "./replay.js";

const HELP = `hookwhy: find out why a webhook signature does not match

  hookwhy verify   check a signature and name the cause when it fails
  hookwhy compare  show how two copies of a body differ
  hookwhy listen   save webhooks that arrive on 127.0.0.1
  hookwhy list     show the saved webhooks
  hookwhy replay   send a saved webhook to a local address
  hookwhy fix      print working code for a framework

verify
  --scheme NAME          ${Object.keys(SCHEMES).join(", ")}
                         (found from the headers when left out)
  --body-file FILE       the raw body, or - for standard input
  --capture NAME         a saved request: an id, a file, or latest
  --request-file FILE    a curl command, a raw HTTP request or header lines;
                         add --body-file when the body is not in it
  -H, --header "N: V"    a request header; repeat as needed
  --signature TEXT       the signature header value, instead of --header
  --timestamp TEXT       the timestamp header value, or the one your code used
  --id TEXT              the message id header value, for schemes that sign it
  --url URL              the full address the sender called, for schemes that
                         sign it; worked out from a capture if left out
  --endpoint ID          the webhook or endpoint id, for senders that sign it but
                         do not send it (PayPal, Standard Webhooks v2a)
  --computed TEXT        the signature your own code calculated
  --tolerance SECONDS    allowed age of the timestamp
  --now SECONDS          pretend this is the current time
  --fix FRAMEWORK        also print working code: ${Object.keys(FRAMEWORKS).join(", ")}
  --dir DIR              where the captures are (default .hookwhy)
  --full                 print all signed bytes
  --json                 print the result as JSON

compare
  --sent-file FILE       the body as the sender has it, or - for standard input
  --received-file FILE   the body as your code got it
  --capture NAME         a saved request to use as the received body
  --dir DIR              where the captures are (default .hookwhy)
  --full                 print every difference, and all of each one
  --json                 print the result as JSON

listen
  --port N               default 4400
  --dir DIR              where to save requests (default .hookwhy)
  --forward URL          also send each request to your app, and answer the
                         sender with what your app says
  --status CODE          answer with this HTTP status, to see a sender retry
  --allow-remote         allow a --forward address that is not on this computer
  --scheme NAME          with a secret, also check each request as it arrives
  --tolerance SECONDS    allowed age of the timestamp

list
  --dir DIR              where the captures are (default .hookwhy)
  --json                 print the list as JSON

replay NAME
  --to URL               where to send it
  --resign               sign again with the current time (needs a secret)
  --url URL              the address to sign, when it is not the one in --to
  --allow-remote         allow an address that is not on this computer
  --scheme NAME          for --resign, when the headers do not show it
  --dir DIR              where the captures are (default .hookwhy)

fix
  --scheme NAME --framework NAME

secret (verify, listen --scheme, replay --resign)
  --secret-env NAME      read it from an environment variable
  --secret-file FILE     read it from a file, byte for byte
  --secret TEXT          visible in your shell history; use for tests only

senders that sign with a private key (discord, sendgrid, standardwebhookskey,
paypal): give the sender's public key or certificate as the secret

a second secret (verify), to learn which one signed the request; repeat as needed
  --other-secret-env NAME   --other-secret-file FILE   --other-secret TEXT

generic scheme
  --algorithm sha1|sha256|sha384|sha512   --encoding hex|base64
  --prefix TEXT          text before the digest, such as sha256=
  --template TEXT        what is signed, such as "{timestamp}.{body}"
                         or "{url}{body}"
  --signature-header NAME   --timestamp-header NAME   --id-header NAME

Exit code of verify
  0  the signature matches
  1  it does not match, or the timestamp is outside the allowed window
  2  wrong usage, or a file that cannot be read
  3  cannot check: the signature is missing or cannot be read
compare exits with 0 when the copies are the same, 1 when they differ.
replay exits with 0 for a 2xx answer, 1 for any other answer, 2 if it could not send.
`;

const text = { type: "string" } as const;
const flag = { type: "boolean" } as const;

class Usage extends Error {}

async function main(argv: string[]): Promise<number> {
  const { values: o, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      scheme: text, "body-file": text, capture: text, header: { type: "string", multiple: true, short: "H" }, signature: text, timestamp: text,
      computed: text, tolerance: text, now: text, fix: text, framework: text, full: flag, json: flag, port: text, dir: text, to: text, resign: flag,
      "allow-remote": flag, "secret-env": text, "secret-file": text, secret: text, algorithm: text, encoding: text, prefix: text, template: text,
      "signature-header": text, "timestamp-header": text, "id-header": text, id: text, url: text, endpoint: text, "request-file": text, forward: text, status: text, "sent-file": text, "received-file": text,
      "other-secret": { type: "string", multiple: true }, "other-secret-env": { type: "string", multiple: true }, "other-secret-file": { type: "string", multiple: true }, help: { type: "boolean", short: "h" }, version: flag,
    },
  });
  const [command, name] = positionals;
  if (o.version) {
    const pkg = JSON.parse(await readFile(new URL("../../package.json", import.meta.url), "utf8")) as { version: string };
    console.log(pkg.version);
    return 0;
  }
  if (o.help || !command) {
    console.log(HELP);
    return command || o.help ? 0 : 2;
  }

  const dir = o.dir ?? ".hookwhy";
  const generic: GenericOptions = {
    algorithm: oneOf("--algorithm", o.algorithm, ["sha1", "sha256", "sha384", "sha512"] as const),
    encoding: oneOf("--encoding", o.encoding, ["hex", "base64"] as const),
    prefix: o.prefix,
    template: o.template,
    signatureHeader: o["signature-header"],
    timestampHeader: o["timestamp-header"],
    idHeader: o["id-header"],
    toleranceSeconds: o.tolerance === undefined ? undefined : whole("--tolerance", o.tolerance),
  };
  const scheme = (id: string | undefined): Scheme => {
    if (!id) throw new Usage("Add --scheme.");
    if (!Object.hasOwn(SCHEMES, id)) throw new Usage(`Unknown scheme "${id}". Use one of: ${Object.keys(SCHEMES).join(", ")}.`);
    return resolveScheme(id as SchemeId, generic);
  };
  const readSecret = async (): Promise<string | undefined> => {
    const given = [o.secret, o["secret-env"], o["secret-file"]].filter((v) => v !== undefined);
    if (given.length > 1) throw new Usage("Give the secret in one way only.");
    if (o.secret !== undefined) return o.secret;
    if (o["secret-env"] !== undefined) {
      const value = process.env[o["secret-env"]];
      if (value === undefined) throw new Usage(`The environment variable ${o["secret-env"]} is not set.`);
      return value;
    }
    return o["secret-file"] === undefined ? undefined : readFile(o["secret-file"], "utf8");
  };
  /** Each extra secret with words that say where it came from. */
  const otherSecrets = async (): Promise<{ from: string; value: string }[]> => {
    const out = (o["other-secret"] ?? []).map((value) => ({ from: "given with --other-secret", value }));
    for (const name of o["other-secret-env"] ?? []) {
      const value = process.env[name];
      if (value === undefined) throw new Usage(`The environment variable ${name} is not set.`);
      out.push({ from: `from --other-secret-env ${name}`, value });
    }
    for (const file of o["other-secret-file"] ?? []) out.push({ from: `from --other-secret-file ${file}`, value: await readFile(file, "utf8") });
    return out.map((s, i) => ({ ...s, from: out.length > 1 ? `${s.from}, number ${i + 1} of ${out.length}` : s.from }));
  };
  const needSecret = async () => {
    const secret = await readSecret();
    if (secret === undefined) throw new Usage("Add the secret with --secret-env, --secret-file or --secret.");
    return secret;
  };

  const signsUrl = (s: Scheme) => s.template.includes("{url}");

  if (command === "verify") {
    const sources = [o["body-file"], o.capture].filter((v) => v !== undefined).length;
    if (sources > 1 || (o.capture !== undefined && o["request-file"] !== undefined) || (!sources && o["request-file"] === undefined)) throw new Usage("Add one of --body-file, --capture or --request-file.");
    if (o["body-file"] === "-" && o["request-file"] === "-") throw new Usage("Only one of the two files can come from standard input.");
    let body: Uint8Array;
    let headers: Record<string, string> = {};
    let path: string | undefined;
    let address: string | undefined;
    const read: string[] = [];
    if (o["request-file"] !== undefined) {
      const request = parseRequest(new Uint8Array(o["request-file"] === "-" ? await stdin() : await readFile(o["request-file"])));
      if (!request.body && o["body-file"] === undefined) throw new Usage(`The request in ${o["request-file"]} has no body${request.notes.length ? ` that can be used. ${request.notes.join(" ")}` : ". Add it with --body-file."}`);
      body = o["body-file"] === undefined ? request.body! : o["body-file"] === "-" ? await stdin() : await readFile(o["body-file"]);
      ({ headers, path, url: address } = request);
      if (o["body-file"] === undefined) read.push(...request.notes);
    } else if (o.capture !== undefined) {
      const capture = await loadCapture(dir, o.capture);
      body = Buffer.from(capture.bodyBase64, "base64");
      headers = headerMap(capture);
      path = capture.path;
    } else {
      body = o["body-file"] === "-" ? await stdin() : await readFile(o["body-file"]!);
    }
    for (const line of o.header ?? []) {
      const at = line.indexOf(":");
      if (at < 1) throw new Usage(`Write headers as "Name: value". Got: ${line}`);
      headers[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim();
    }
    const chosen = scheme(o.scheme ?? detectScheme(headers));
    const guessed = o.url === undefined && address === undefined && path !== undefined && signsUrl(chosen) ? guessUrl(headers, path) : undefined;
    const framework = oneOf("--fix", o.fix, Object.keys(FRAMEWORKS) as Framework[]);
    const input = new Uint8Array(body);
    const others = await otherSecrets();
    const report = await explain({
      scheme: chosen.id, secret: await needSecret(), otherSecrets: others.map((s) => s.value), body: input, headers, signature: o.signature, timestamp: o.timestamp, id: o.id, url: o.url ?? address ?? guessed, endpoint: o.endpoint,
      computed: o.computed,
      now: o.now === undefined ? undefined : whole("--now", o.now),
      toleranceSeconds: generic.toleranceSeconds, generic,
    });
    report.notes.push(...read);
    if (guessed) report.notes.push(`The address was worked out from the saved headers: ${guessed}. If that is not what is set at the sender, give the right one with --url.`);
    const code = framework && snippet(report.scheme, framework);
    if (o.json) {
      const bytes = (_: string, v: unknown) => (v instanceof Uint8Array ? { base64: toBase64(v) } : v);
      console.log(JSON.stringify({ ...report, scheme: chosen.id, ...(code ? { fix: code } : {}) }, bytes, 2));
    } else {
      const main = o.secret !== undefined ? "given with --secret" : o["secret-env"] !== undefined ? `from --secret-env ${o["secret-env"]}` : `from --secret-file ${o["secret-file"]}`;
      console.log(printReport(report, input, o.full ?? false, others.length ? [main, ...others.map((s) => s.from)] : []));
      if (code) console.log(`\nWorking code for ${FRAMEWORKS[framework]}:\n\n${code.code}`);
      else if (report.status !== "valid") console.log(`Working code: hookwhy fix --scheme ${chosen.id} --framework express`);
    }
    return report.status === "valid" ? 0 : report.status === "cannot-check" ? 3 : 1;
  }

  if (command === "compare") {
    if (o["sent-file"] === undefined) throw new Usage("Add --sent-file with the body as the sender has it.");
    if ((o["received-file"] === undefined) === (o.capture === undefined)) throw new Usage("Add either --received-file or --capture for the body your code got.");
    if (o["sent-file"] === "-" && o["received-file"] === "-") throw new Usage("Only one of the two bodies can come from standard input.");
    const read = async (file: string) => new Uint8Array(file === "-" ? await stdin() : await readFile(file));
    const sent = await read(o["sent-file"]);
    const received = o.capture !== undefined ? new Uint8Array(Buffer.from((await loadCapture(dir, o.capture)).bodyBase64, "base64")) : await read(o["received-file"]!);
    const result = compare(sent, received);
    if (o.json) console.log(JSON.stringify(result, (_: string, v: unknown) => (v instanceof Uint8Array ? { base64: toBase64(v) } : v), 2));
    else console.log(printComparison(result, o.full ?? false));
    return result.same ? 0 : 1;
  }

  if (command === "list") {
    const rows = (await listCaptures(dir)).map((c) => {
      const found = detectScheme(headerMap(c));
      return { id: c.id, receivedAt: c.receivedAt, method: c.method, path: c.path, bytes: Buffer.from(c.bodyBase64, "base64").length, scheme: found ?? null };
    });
    if (o.json) console.log(JSON.stringify(rows, null, 2));
    else if (!rows.length) console.log(`There are no captures in ${dir}. Run "hookwhy listen" first.`);
    else {
      for (const r of rows) console.log(`${r.id}  ${r.receivedAt}  ${r.method} ${r.path}  ${r.bytes} byte${r.bytes === 1 ? "" : "s"}  ${r.scheme ? SCHEMES[r.scheme].name : "sender not recognised"}`);
      console.log(`\n${rows.length} capture${rows.length === 1 ? "" : "s"} in ${dir}, oldest first. Check one with: hookwhy verify --capture ID --secret-env NAME`);
    }
    return 0;
  }

  if (command === "fix") {
    const framework = oneOf("--framework", o.framework, Object.keys(FRAMEWORKS) as Framework[]);
    if (!framework) throw new Usage(`Add --framework: ${Object.keys(FRAMEWORKS).join(", ")}.`);
    console.log(snippet(scheme(o.scheme), framework).code);
    return 0;
  }

  if (command === "listen") {
    const check = o.scheme ? scheme(o.scheme) : undefined;
    if (check?.endpointName && !o.endpoint) throw new Usage(`Add --endpoint with the ${check.endpointName.toLowerCase()}. ${check.name} signs it but does not send it.`);
    const secret = check ? await needSecret() : undefined;
    const port = o.port === undefined ? 4400 : whole("--port", o.port);
    if (port > 65535) throw new Usage("--port must be 65535 or less.");
    if (o.forward !== undefined && o.status !== undefined) throw new Usage("Use --forward or --status, not both.");
    const status = o.status === undefined ? undefined : whole("--status", o.status);
    if (status !== undefined && (status < 200 || status > 599)) throw new Usage("--status must be from 200 to 599.");
    if (o.forward !== undefined && !/^https?:\/\//i.test(o.forward)) throw new Usage(`This is not a full address: ${o.forward}. It must start with http:// or https://.`);
    const forward = o.forward === undefined ? undefined : new URL(o.forward);
    if (forward && (forward.hostname === "localhost" || isLoopback(forward.hostname)) && Number(forward.port) === port) throw new Usage("--forward points back at this listener.");
    /** The path of the address given, or the one that was called when there is none. The query string is kept. */
    const target = (path: string) => {
      const called = new URL(path, "http://x");
      const to = new URL(forward!);
      if (to.pathname === "/") to.pathname = called.pathname;
      if (!to.search) to.search = called.search;
      return to.href;
    };
    const answer = forward
      ? async (capture: Capture) => {
          const to = target(capture.path);
          try {
            const result = await replay(capture, to, { allowRemote: o["allow-remote"] ?? false });
            console.log(`${capture.id} -> ${to}: HTTP ${result.status}`);
            return result;
          } catch (error) {
            console.log(`${capture.id} -> ${to}: not delivered. ${(error as Error).message}`);
            return { status: 502, body: "hookwhy saved this request, but could not pass it on\n" };
          }
        }
      : status === undefined ? undefined : async () => ({ status, body: `answered with ${status} by hookwhy\n` });
    const server = await listen({
      port,
      dir,
      answer,
      onCapture: async (capture: Capture) => {
        const body = new Uint8Array(Buffer.from(capture.bodyBase64, "base64"));
        console.log(`${capture.receivedAt}  ${capture.method} ${capture.path}  ${body.length} bytes  ${capture.id}`);
        if (!check) return;
        const headers = headerMap(capture);
        const report = await explain({ scheme: check.id, secret: secret!, body, headers, url: signsUrl(check) ? guessUrl(headers, capture.path) : undefined, endpoint: o.endpoint, toleranceSeconds: generic.toleranceSeconds, generic });
        console.log(report.status === "valid" ? "  signature matches" : printReport(report, body, false).replace(/^/gm, "  "));
      },
    });
    const address = server.address();
    console.log(`Listening on http://127.0.0.1:${typeof address === "object" && address ? address.port : port}`);
    console.log(`Saving requests to ${dir}. They can hold personal data, so keep that folder out of git.`);
    const stop = () => {
      server.close(() => process.exit(0));
      server.closeAllConnections();
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return -1;
  }

  if (command === "replay") {
    if (!name) throw new Usage("Say which capture to replay: an id, a file, or latest.");
    if (!o.to) throw new Usage("Add --to with the address to send it to.");
    if (!URL.canParse(o.to)) throw new Usage(`This is not a full URL: ${o.to}`);
    const capture = await loadCapture(dir, name);
    let replaceHeaders: Record<string, string> | undefined;
    if (o.resign) {
      const signer = schemeFor(scheme(o.scheme ?? detectScheme(headerMap(capture))), headerMap(capture)).scheme;
      // A signed message id stays the same when a sender tries again, so keep the one that arrived.
      const id = signer.idHeader ? headerMap(capture)[signer.idHeader] : undefined;
      replaceHeaders = await sign(signer, await needSecret(), new Uint8Array(Buffer.from(capture.bodyBase64, "base64")), undefined, id, o.url ?? o.to);
    }
    const result = await replay(capture, o.to, { allowRemote: o["allow-remote"] ?? false, replaceHeaders });
    console.log(`${capture.id} -> ${o.to}: HTTP ${result.status}`);
    if (result.body) console.log(result.body);
    return result.status >= 200 && result.status < 300 ? 0 : 1;
  }

  throw new Usage(`Unknown command "${command}".`);
}

function oneOf<T extends string>(name: string, value: string | undefined, allowed: readonly T[]): T | undefined {
  if (value === undefined) return undefined;
  if (!allowed.includes(value as T)) throw new Usage(`${name} must be one of: ${allowed.join(", ")}.`);
  return value as T;
}

function whole(name: string, value: string): number {
  if (!/^\d{1,12}$/.test(value)) throw new Usage(`${name} must be a whole number.`);
  return Number(value);
}

async function stdin(): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (error: Error & { code?: string }) => {
    console.error(error.message);
    if (error instanceof Usage || error.code?.startsWith("ERR_PARSE_ARGS")) console.error(`Run "hookwhy --help" to see the options.`);
    process.exitCode = 2;
  },
);
