import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { headersFor, SECRETS } from "./helpers.mjs";

const MAIN = new URL("../dist/cli/main.js", import.meta.url).pathname;
const dir = await mkdtemp(join(tmpdir(), "hookwhy-"));
after(() => rm(dir, { recursive: true, force: true }));

const start = (args, env = {}) => spawn(process.execPath, [MAIN, ...args], { cwd: dir, env: { ...process.env, ...env } });
function run(args, { input, env } = {}) {
  return new Promise((resolve) => {
    const child = start(args, env);
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("close", (code) => resolve({ code, out, err }));
    child.stdin.end(input);
  });
}

const BODY = '{"text":"Zoë"}\r\n';
const line = (headers) => Object.entries(headers).flatMap(([k, v]) => ["-H", `${k}: ${v}`]);

test("verify: match, mismatch and wrong usage have their own exit codes", async () => {
  await writeFile(join(dir, "body"), BODY);
  const env = { S: SECRETS.github };
  const base = ["verify", "--body-file", "body", "--secret-env", "S"];
  const good = await run([...base, ...line(headersFor("github", BODY))], { env });
  assert.equal(good.code, 0, good.err);
  assert.match(good.out, /GitHub: MATCH/);

  const bad = await run([...base, ...line(headersFor("github", BODY.trim()))], { env });
  assert.equal(bad.code, 1);
  assert.match(bad.out, /Reproduced with: the trailing CRLF removed/);
  assert.match(bad.out, /same|First difference/);

  const wrong = await run([...base, ...line(headersFor("github", BODY, { key: "other" }))], { env });
  assert.equal(wrong.code, 1);
  assert.match(wrong.out, /no known cause reproduces/);
  assert.doesNotMatch(wrong.out, /Reproduced with/);

  for (const extra of [["--scheme", "github"], ["-H", "X-Hub-Signature-256: sha256=abc"]]) {
    const unclear = await run([...base, ...extra], { env });
    assert.equal(unclear.code, 3);
    assert.match(unclear.out, /CANNOT CHECK/);
  }
  assert.equal((await run([...base, "--body-file", "no-such-file", "--scheme", "github"], { env })).code, 2);
  assert.equal((await run(["verify"])).code, 2);
  assert.equal((await run(["verify", "--nonsense"])).code, 2);
  assert.equal((await run([...base, "--scheme", "constructor"], { env })).code, 2);
  assert.equal((await run(["--help"])).code, 0);
  assert.equal((await run(["--version"])).out.trim(), "0.1.0");
});

test("verify: secret file is used byte for byte, body from standard input, JSON output", async () => {
  await writeFile(join(dir, "secret"), `${SECRETS.stripe}\n`);
  const t = Math.floor(Date.now() / 1000);
  const r = await run(["verify", "--body-file", "-", "--secret-file", "secret", "--json", "--fix", "flask", ...line(headersFor("stripe", BODY, { t }))], { input: BODY });
  assert.equal(r.code, 1);
  const report = JSON.parse(r.out);
  assert.deepEqual(report.explanation.causes.map((c) => c.id), ["secret-whitespace"]);
  assert.equal(Buffer.from(report.explanation.signedBody.base64, "base64").toString(), BODY);
  assert.equal(report.fix.language, "python");
  assert.ok(!r.out.includes(SECRETS.stripe), "the secret is not printed");
});

test("listen saves exact bytes on 127.0.0.1, and replay sends them again", async () => {
  const child = start(["listen", "--port", "0", "--scheme", "slack", "--secret-env", "S"], { S: SECRETS.slack });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  const until = async (pattern) => {
    for (let i = 0; i < 200 && !pattern.test(out); i++) await new Promise((r) => setTimeout(r, 25));
    assert.match(out, pattern);
  };
  const received = [];
  const app = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    received.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
    res.writeHead(req.url === "/move" ? 302 : 200, { location: "http://example.com/" }).end("ok");
  });
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  const target = `http://127.0.0.1:${app.address().port}/hook`;
  try {
    await until(/Listening on http:\/\/127\.0\.0\.1:\d+/);
    const port = Number(/127\.0\.0\.1:(\d+)/.exec(out)[1]);

    const outside = Object.values(networkInterfaces()).flat().find((a) => a.family === "IPv4" && !a.internal);
    if (outside) await assert.rejects(fetch(`http://${outside.address}:${port}/`, { signal: AbortSignal.timeout(2000) }), "only reachable on loopback");

    const old = Math.floor(Date.now() / 1000) - 3600;
    const body = Buffer.concat([Buffer.from(BODY), Buffer.from([0xff, 0x00])]);
    const answer = await fetch(`http://127.0.0.1:${port}/in?x=1`, { method: "POST", headers: { ...headersFor("slack", body, { t: old }), "X-Custom": "kept", Connection: "close" }, body });
    assert.equal(await answer.text(), "captured\n");
    await until(/timestamp is outside the allowed window/i);

    const [file] = await readdir(join(dir, ".hookwhy"));
    const path = join(dir, ".hookwhy", file);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    const capture = JSON.parse(await readFile(path, "utf8"));
    assert.deepEqual(Buffer.from(capture.bodyBase64, "base64"), body);
    assert.equal(capture.path, "/in?x=1");

    const verify = await run(["verify", "--capture", "latest", "--secret-env", "S", "--now", String(old)], { env: { S: SECRETS.slack } });
    assert.equal(verify.code, 0, verify.out + verify.err);

    const plain = await run(["replay", "latest", "--to", target]);
    assert.equal(plain.code, 0, plain.err);
    assert.deepEqual(received[0].body, body);
    assert.equal(received[0].headers["x-custom"], "kept");
    assert.equal(received[0].headers["x-slack-request-timestamp"], String(old));

    const fresh = await run(["replay", capture.id, "--to", target.replace("127.0.0.1", "localhost"), "--resign", "--secret-env", "S"], { env: { S: SECRETS.slack } });
    assert.equal(fresh.code, 0, fresh.err);
    const t = Number(received[1].headers["x-slack-request-timestamp"]);
    assert.ok(Math.abs(t - Date.now() / 1000) < 30);
    assert.equal(received[1].headers["x-slack-signature"], headersFor("slack", body, { t })["X-Slack-Signature"]);

    // These addresses are reserved, so nothing real can be reached even if the check broke.
    for (const to of ["http://192.0.2.1/", "http://[2001:db8::1]/", "ftp://127.0.0.1/"]) {
      const r = await run(["replay", "latest", "--to", to]);
      assert.equal(r.code, 2, to);
    }
    assert.match((await run(["replay", "latest", "--to", "http://192.0.2.1/"])).err, /--allow-remote/);

    const moved = await run(["replay", "latest", "--to", target.replace("/hook", "/move")]);
    assert.equal(moved.code, 1);
    assert.match(moved.out, /HTTP 302/);
  } finally {
    child.kill("SIGTERM");
    app.close();
  }
});

test("replay refuses a name that points outside this computer", async () => {
  const { replay, isLoopback } = await import("../dist/cli/replay.js");
  assert.ok(isLoopback("127.8.9.1") && isLoopback("::1") && isLoopback("::ffff:127.0.0.1"));
  assert.ok(!isLoopback("10.0.0.1") && !isLoopback("0.0.0.0") && !isLoopback("::ffff:8.8.8.8") && !isLoopback("localhost"));
  const capture = { method: "POST", path: "/", headers: [], bodyBase64: "" };
  assert.throws(() => replay(capture, "http://10.0.0.1/", { allowRemote: false }), /--allow-remote/);
  for (const addresses of [["192.0.2.1"], ["127.0.0.1", "192.0.2.1"]]) {
    const resolve = (_name, _options, done) => done(null, addresses.map((address) => ({ address, family: 4 })));
    await assert.rejects(replay(capture, "http://looks-local.test:9/", { allowRemote: false, resolve }), /--allow-remote/);
  }
});

test("listen --forward gives the app's answer back, and --status answers as told", async () => {
  const received = [];
  const app = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    received.push({ url: req.url, host: req.headers.host, custom: req.headers["x-custom"], body: Buffer.concat(chunks) });
    res.writeHead(req.url.startsWith("/bad") ? 401 : 201).end("from the app");
  });
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${app.address().port}`;
  const children = [];
  const listening = async (args) => {
    const child = start(["listen", "--port", "0", "--dir", "forwarded", ...args]);
    children.push(child);
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    for (let i = 0; i < 400 && !/Listening on \S+/.test(out); i++) await new Promise((r) => setTimeout(r, 25));
    return { at: /Listening on (\S+)/.exec(out)[1], out: () => out };
  };
  const send = async (at, path) => {
    const r = await fetch(at + path, { method: "POST", headers: { "X-Custom": "kept", Connection: "close" }, body: Buffer.from([0xff, 0, 1]) });
    return [r.status, await r.text()];
  };
  try {
    const [root, fixed, status, dead] = await Promise.all([listening(["--forward", origin]), listening(["--forward", `${origin}/bad`]), listening(["--status", "503"]), listening(["--forward", "http://127.0.0.1:9/"])]);
    assert.deepEqual(await send(root.at, "/in?x=1"), [201, "from the app"]);
    assert.deepEqual(received[0], { url: "/in?x=1", host: new URL(origin).host, custom: "kept", body: Buffer.from([0xff, 0, 1]) });
    assert.deepEqual(await send(fixed.at, "/in?x=1"), [401, "from the app"]);
    assert.equal(received[1].url, "/bad?x=1");
    assert.deepEqual(await send(status.at, "/"), [503, "answered with 503 by hookwhy\n"]);
    // The request is saved even when nothing is there to take it.
    assert.equal((await send(dead.at, "/"))[0], 502);
    assert.match(dead.out(), /not delivered/);
    assert.equal((await readdir(join(dir, "forwarded"))).length, 4);
  } finally {
    for (const child of children) child.kill("SIGTERM");
    app.close();
  }
  for (const args of [["--forward", "nowhere"], ["--forward", "http://127.0.0.1:4400/"], ["--status", "99"], ["--status", "500", "--forward", origin]]) {
    const r = await run(["listen", ...args]);
    assert.equal(r.code, 2, args.join(" "));
  }
});
