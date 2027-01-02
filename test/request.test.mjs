import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { parseRequest } from "../dist/core/index.js";
import { buf, headersFor, NOW, SECRETS } from "./helpers.mjs";

const parse = (text) => parseRequest(new Uint8Array(buf(text)));
const text = (bytes) => Buffer.from(bytes).toString("utf8");

test("a raw HTTP request keeps every byte of its body", () => {
  const body = Buffer.concat([Buffer.from('{"n":"Zoë"}\r\n\r\n'), Buffer.from([0xff, 0, 0x80])]);
  const r = parse(Buffer.concat([Buffer.from("POST /hook?a=1 HTTP/1.1\r\nHost: example.com\r\nX-Signature: ab: cd\r\n\r\n"), body]));
  assert.deepEqual([r.method, r.path, r.headers], ["POST", "/hook?a=1", { host: "example.com", "x-signature": "ab: cd" }]);
  assert.deepEqual(Buffer.from(r.body), body);
  assert.deepEqual(r.notes, []);
  const short = parse("POST / HTTP/1.1\nContent-Length: 2\n\n{}\n");
  assert.match(short.notes[0], /says 2 bytes, but the body here has 3/);
  const chunked = parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n");
  assert.equal(chunked.body, undefined);
  assert.match(chunked.notes[0], /in chunks/);
});

test("header lines alone give headers and no body, and other text is refused", () => {
  assert.deepEqual(parse("X-Signature: abc\nX-Name: Zoë"), { headers: { "x-signature": "abc", "x-name": "Zoë" }, notes: [] });
  for (const bad of ["", "   \n", "hello there", "GET / HTTP/1.1\n\n{}", '{"a": 1}']) assert.throws(() => parse(bad), /empty|not a header|no headers/, JSON.stringify(bad));
});

test("curl commands are read as a shell reads them", () => {
  const same = (command, body, rest = {}) => {
    const r = parse(command);
    assert.equal(r.body && text(r.body), body, command);
    for (const [key, value] of Object.entries(rest)) assert.deepEqual(r[key], value, command);
  };
  same(`curl https://example.com/h -H 'X-Sig: a' -d '{"a":1}'`, '{"a":1}', { method: "POST", url: "https://example.com/h", headers: { "x-sig": "a", "content-type": "application/x-www-form-urlencoded" } });
  same(`$ curl -X PUT 'https://example.com/?a=1&b=2' \\\n  -H "X-Sig: say \\"hi\\"" \\\n  --data-raw $'it\\'s\\n\\u00eb\\x21'`, "it's\në!", { method: "PUT", url: "https://example.com/?a=1&b=2" });
  same(`curl --url=example.com -HX-Sig:a -da=1 -d b=2 -o out.txt -s | jq .`, "a=1&b=2", { url: "http://example.com", headers: { "x-sig": "a", "content-type": "application/x-www-form-urlencoded" } });
  same(`curl --json '{}' example.com`, "{}", { headers: { "content-type": "application/json" } });
  same(`curl example.com --data-raw '@not a file'`, "@not a file");
  same(`curl example.com`, undefined, { method: "GET" });
  // $(...) and backticks stay as text. Nothing is run.
  same('curl example.com -d "$(whoami)`id`"', "$(whoami)`id`");
  assert.throws(() => parse("curl example.com -d @body.json"), /from the file body\.json/);
  assert.throws(() => parse("curl example.com -F a=1"), /cannot rebuild/);
  assert.throws(() => parse("curl example.com -d '{"), /never closed/);
});

test("the shell splits these commands the same way", () => {
  const commands = [`'a b' "c\\"d" e\\ f`, `$'x\\ty' "a\\$b" ''`, `a'b'"c"d "\\n" '\\n'`];
  for (const words of commands) {
    const shell = execFileSync("bash", ["-c", `printf '%s\\0' ${words}`], { encoding: "utf8" }).split("\0").slice(0, -1);
    const ours = words && parse(`curl ${shell.map((_, i) => i).join(" ")} -H 'x: y' -d ${words.split(/ (?=(?:[^'"]|'[^']*'|"(?:\\.|[^"])*")*$)/)[0]}`).body;
    assert.equal(text(ours), shell[0], words);
  }
});

test("verify --request-file works for curl, raw HTTP and headers with a body file", () => {
  const dir = mkdtempSync(join(tmpdir(), "hookwhy-request-"));
  const main = new URL("../dist/cli/main.js", import.meta.url).pathname;
  const run = (args) => {
    try {
      return { code: 0, out: execFileSync(process.execPath, [main, "verify", "--secret", SECRETS.slack, "--now", String(NOW), ...args], { cwd: dir, encoding: "utf8", stdio: "pipe" }) };
    } catch (error) {
      return { code: error.status, out: error.stdout + error.stderr };
    }
  };
  try {
    const body = '{"text":"hi"}';
    const lines = Object.entries(headersFor("slack", body)).map(([k, v]) => `${k}: ${v}`);
    writeFileSync(join(dir, "curl"), `curl https://example.com/h ${lines.map((l) => `-H '${l}'`).join(" ")} --data-raw '${body}'`);
    writeFileSync(join(dir, "http"), `POST /h HTTP/1.1\r\n${lines.join("\r\n")}\r\n\r\n${body}`);
    writeFileSync(join(dir, "pretty"), `POST /h HTTP/1.1\r\n${lines.join("\r\n")}\r\n\r\n{ "text": "hi" }`);
    writeFileSync(join(dir, "headers"), lines.join("\n"));
    writeFileSync(join(dir, "body"), body);
    for (const file of ["curl", "http"]) assert.equal(run(["--request-file", file]).code, 0, file);
    const changed = run(["--request-file", "pretty"]);
    assert.equal(changed.code, 1);
    assert.match(changed.out, /parsed and written out again/);
    assert.equal(run(["--request-file", "headers", "--body-file", "body"]).code, 0);
    const none = run(["--request-file", "headers"]);
    assert.equal(none.code, 2);
    assert.match(none.out, /has no body.*--body-file/);
    assert.equal(run(["--request-file", "curl", "--capture", "latest"]).code, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
