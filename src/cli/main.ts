#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  detectScheme, explain, FRAMEWORKS, type Framework, type GenericOptions, resolveScheme, SCHEMES, type Scheme, type SchemeId, sign, snippet, toBase64,
} from "../core/index.js";
import { type Capture, headerMap, loadCapture } from "./capture.js";
import { listen } from "./listen.js";
import { printReport } from "./print.js";
import { replay } from "./replay.js";

const HELP = `hookwhy: find out why a webhook signature does not match

  hookwhy verify   check a signature and name the cause when it fails
  hookwhy listen   save webhooks that arrive on 127.0.0.1
  hookwhy replay   send a saved webhook to a local address
  hookwhy fix      print working code for a framework

verify
  --scheme NAME          ${Object.keys(SCHEMES).join(", ")}
                         (found from the headers when left out)
  --body-file FILE       the raw body, or - for standard input
  --capture NAME         a saved request: an id, a file, or latest
  -H, --header "N: V"    a request header; repeat as needed
  --signature TEXT       the signature header value, instead of --header
  --timestamp TEXT       the timestamp header value, or the one your code used
  --computed TEXT        the signature your own code calculated
  --tolerance SECONDS    allowed age of the timestamp
  --now SECONDS          pretend this is the current time
  --fix FRAMEWORK        also print working code: ${Object.keys(FRAMEWORKS).join(", ")}
  --dir DIR              where the captures are (default .hookwhy)
  --full                 print all signed bytes
  --json                 print the result as JSON

listen
  --port N               default 4400
  --dir DIR              where to save requests (default .hookwhy)
  --scheme NAME          with a secret, also check each request as it arrives
  --tolerance SECONDS    allowed age of the timestamp

replay NAME
  --to URL               where to send it
  --resign               sign again with the current time (needs a secret)
  --allow-remote         allow an address that is not on this computer
  --scheme NAME          for --resign, when the headers do not show it
  --dir DIR              where the captures are (default .hookwhy)

fix
  --scheme NAME --framework NAME

secret (verify, listen --scheme, replay --resign)
  --secret-env NAME      read it from an environment variable
  --secret-file FILE     read it from a file, byte for byte
  --secret TEXT          visible in your shell history; use for tests only

generic scheme
  --algorithm sha1|sha256|sha384|sha512   --encoding hex|base64
  --prefix TEXT          text before the digest, such as sha256=
  --template TEXT        what is signed, such as "{timestamp}.{body}"
  --signature-header NAME   --timestamp-header NAME

Exit code of verify
  0  the signature matches
  1  it does not match, or the timestamp is outside the allowed window
  2  wrong usage, or a file that cannot be read
  3  cannot check: the signature is missing or cannot be read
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
      "signature-header": text, "timestamp-header": text, help: { type: "boolean", short: "h" }, version: flag,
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
  const needSecret = async () => {
    const secret = await readSecret();
    if (secret === undefined) throw new Usage("Add the secret with --secret-env, --secret-file or --secret.");
    return secret;
  };

  if (command === "verify") {
    if ((o["body-file"] === undefined) === (o.capture === undefined)) throw new Usage("Add either --body-file or --capture.");
    let body: Uint8Array;
    let headers: Record<string, string> = {};
    if (o.capture !== undefined) {
      const capture = await loadCapture(dir, o.capture);
      body = Buffer.from(capture.bodyBase64, "base64");
      headers = headerMap(capture);
    } else {
      body = o["body-file"] === "-" ? await stdin() : await readFile(o["body-file"]!);
    }
    for (const line of o.header ?? []) {
      const at = line.indexOf(":");
      if (at < 1) throw new Usage(`Write headers as "Name: value". Got: ${line}`);
      headers[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim();
    }
    const chosen = scheme(o.scheme ?? detectScheme(headers));
    const framework = oneOf("--fix", o.fix, Object.keys(FRAMEWORKS) as Framework[]);
    const input = new Uint8Array(body);
    const report = await explain({
      scheme: chosen.id, secret: await needSecret(), body: input, headers, signature: o.signature, timestamp: o.timestamp, computed: o.computed,
      now: o.now === undefined ? undefined : whole("--now", o.now),
      toleranceSeconds: generic.toleranceSeconds, generic,
    });
    const code = framework && snippet(chosen, framework);
    if (o.json) {
      const bytes = (_: string, v: unknown) => (v instanceof Uint8Array ? { base64: toBase64(v) } : v);
      console.log(JSON.stringify({ ...report, scheme: chosen.id, ...(code ? { fix: code } : {}) }, bytes, 2));
    } else {
      console.log(printReport(report, input, o.full ?? false));
      if (code) console.log(`\nWorking code for ${FRAMEWORKS[framework]}:\n\n${code.code}`);
      else if (report.status !== "valid") console.log(`Working code: hookwhy fix --scheme ${chosen.id} --framework express`);
    }
    return report.status === "valid" ? 0 : report.status === "cannot-check" ? 3 : 1;
  }

  if (command === "fix") {
    const framework = oneOf("--framework", o.framework, Object.keys(FRAMEWORKS) as Framework[]);
    if (!framework) throw new Usage(`Add --framework: ${Object.keys(FRAMEWORKS).join(", ")}.`);
    console.log(snippet(scheme(o.scheme), framework).code);
    return 0;
  }

  if (command === "listen") {
    const check = o.scheme ? scheme(o.scheme) : undefined;
    const secret = check ? await needSecret() : undefined;
    const port = o.port === undefined ? 4400 : whole("--port", o.port);
    if (port > 65535) throw new Usage("--port must be 65535 or less.");
    const server = await listen({
      port,
      dir,
      onCapture: async (capture: Capture) => {
        const body = new Uint8Array(Buffer.from(capture.bodyBase64, "base64"));
        console.log(`${capture.receivedAt}  ${capture.method} ${capture.path}  ${body.length} bytes  ${capture.id}`);
        if (!check) return;
        const report = await explain({ scheme: check.id, secret: secret!, body, headers: headerMap(capture), toleranceSeconds: generic.toleranceSeconds, generic });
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
      const signer = scheme(o.scheme ?? detectScheme(headerMap(capture)));
      replaceHeaders = await sign(signer, await needSecret(), new Uint8Array(Buffer.from(capture.bodyBase64, "base64")));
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
