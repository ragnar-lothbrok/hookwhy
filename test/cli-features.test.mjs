import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { explain } from "../dist/core/index.js";
import { headersFor, MESSAGE_ID, SECRETS } from "./helpers.mjs";

const MAIN = new URL("../dist/cli/main.js", import.meta.url).pathname;
const dir = await mkdtemp(join(tmpdir(), "hookwhy-features-"));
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
const line = (headers) => Object.entries(headers).flatMap(([k, v]) => ["-H", `${k}: ${v}`]);
const BODY = '{"text":"Zoë"}';

test("compare: files, standard input, exit codes, JSON and wrong usage", async () => {
  await writeFile(join(dir, "sent"), BODY);
  await writeFile(join(dir, "received"), `${BODY}\r\n`);
  const same = await run(["compare", "--sent-file", "sent", "--received-file", "sent"]);
  assert.equal(same.code, 0, same.err);
  assert.match(same.out, /SAME\. The two copies are equal byte for byte\./);

  const different = await run(["compare", "--sent-file", "sent", "--received-file", "received"]);
  assert.equal(different.code, 1);
  assert.match(different.out, /Sender's copy: 15 bytes\. Your copy: 17 bytes\./);
  assert.match(different.out, /DIFFERENT in 1 place\./);
  assert.match(different.out, /At byte 15 of the sender's copy, byte 15 of yours:\n {2}sender: \(nothing\)\n {2}yours: {2}\\r\\n/);
  assert.match(different.out, /The sender's copy is your copy with: the trailing CRLF removed/);

  const piped = await run(["compare", "--sent-file", "-", "--received-file", "received", "--json"], { input: '{"text":"Zoe"}' });
  assert.equal(piped.code, 1);
  const json = JSON.parse(piped.out);
  assert.equal(json.same, false);
  assert.deepEqual(json.explainedBy, []);
  assert.equal(Buffer.from(json.differences[0].received.base64, "base64").toString(), "ë");

  const many = Array.from({ length: 30 }, (_, i) => `line ${i}`).join("\n");
  await writeFile(join(dir, "many"), many);
  await writeFile(join(dir, "many2"), many.replaceAll("line", "LINE"));
  const cut = await run(["compare", "--sent-file", "many", "--received-file", "many2"]);
  assert.match(cut.out, /DIFFERENT in 30 places\./);
  assert.match(cut.out, /10 more not shown\. Add --full to see them all\./);
  assert.match(cut.out, /No single known change turns one copy into the other\./);
  const full = await run(["compare", "--sent-file", "many", "--received-file", "many2", "--full"]);
  assert.equal(full.out.match(/^At byte/gm).length, 30);

  for (const args of [["compare"], ["compare", "--sent-file", "sent"], ["compare", "--sent-file", "sent", "--received-file", "received", "--capture", "latest"], ["compare", "--sent-file", "-", "--received-file", "-"], ["compare", "--sent-file", "missing", "--received-file", "sent"]]) {
    const r = await run(args);
    assert.equal(r.code, 2, args.join(" "));
    assert.equal(r.out, "");
  }
});

test("verify: a second secret from the environment, a file or the command line, named by where it came from", async () => {
  await writeFile(join(dir, "body"), BODY);
  await writeFile(join(dir, "old-secret"), "example-old-secret");
  const signedWithOld = line(headersFor("github", BODY, { key: "example-old-secret" }));
  const base = ["verify", "--body-file", "body", "--secret-env", "NEW"];
  const env = { NEW: SECRETS.github, OLD: "example-old-secret" };

  for (const [flags, words] of [
    [["--other-secret-env", "OLD"], /Signed with: other secret 1 \(from --other-secret-env OLD\)/],
    [["--other-secret-file", "old-secret"], /Signed with: other secret 1 \(from --other-secret-file old-secret\)/],
    [["--other-secret", "nothing", "--other-secret", "example-old-secret"], /Signed with: other secret 2 \(given with --other-secret, number 2 of 2\)/],
  ]) {
    const r = await run([...base, ...flags, ...signedWithOld], { env });
    assert.equal(r.code, 1, r.err);
    assert.match(r.out, /GitHub: NO MATCH as given/);
    assert.match(r.out, words);
    assert.match(r.out, /\* Another secret signed this request/);
    assert.ok(!r.out.includes("example-old-secret") && !r.out.includes(SECRETS.github), "no secret is printed");
  }

  const current = await run([...base, "--other-secret-env", "OLD", ...line(headersFor("github", BODY))], { env });
  assert.equal(current.code, 0);
  assert.match(current.out, /Signed with: the main secret \(from --secret-env NEW\)/);

  const neither = await run([...base, "--other-secret-env", "OLD", ...line(headersFor("github", BODY, { key: "a third one" }))], { env });
  assert.equal(neither.code, 1);
  assert.match(neither.out, /None of the 2 secrets reproduces the signature\./);

  const json = JSON.parse((await run([...base, "--other-secret-env", "OLD", "--json", ...signedWithOld], { env })).out);
  assert.equal(json.explanation.secretIndex, 1);
  assert.equal(json.explanation.causes[0].id, "secret-other");

  const unset = await run([...base, "--other-secret-env", "NOT_SET_ANYWHERE", ...signedWithOld], { env });
  assert.equal(unset.code, 2);
  assert.match(unset.err, /NOT_SET_ANYWHERE is not set/);
  // Without any extra secret the output is as before: no line about which secret.
  assert.doesNotMatch((await run([...base, ...line(headersFor("github", BODY))], { env })).out, /Signed with/);
});

test("verify: the message id comes from the header or from --id, and fix prints code for the new senders", async () => {
  const t = Math.floor(Date.now() / 1000);
  const { "Webhook-Id": id, ...rest } = headersFor("standardwebhooks", BODY, { t });
  const base = ["verify", "--body-file", "body", "--secret-env", "S", ...line(rest)];
  const env = { S: SECRETS.standardwebhooks };
  const missing = await run(base, { env });
  assert.equal(missing.code, 1);
  assert.match(missing.out, /There is no message id/);
  const given = await run([...base, "--id", id], { env });
  assert.equal(given.code, 0, given.out);
  assert.match(given.out, /Standard Webhooks: MATCH/);
  assert.match(given.out, new RegExp(`${MESSAGE_ID}\\.${t}\\.`));

  // Paddle allows 5 seconds, and a busy computer can take longer than that to start the command.
  const paddle = (now) => run(["verify", "--body-file", "body", "--secret-env", "S", "--now", String(now), ...line(headersFor("paddle", BODY, { t }))], { env: { S: SECRETS.paddle } });
  const inTime = await paddle(t + 5);
  assert.equal(inTime.code, 0, inTime.out);
  assert.equal((await paddle(t + 6)).code, 1);
  for (const scheme of ["standardwebhooks", "svix", "paddle"]) {
    const fix = await run(["fix", "--scheme", scheme, "--framework", "express"]);
    assert.equal(fix.code, 0);
    assert.match(fix.out, /function isValid\(rawBody, header/);
  }
  const generic = await run(["verify", "--scheme", "generic", "--body-file", "body", "--secret", "k", "--template", "{id}.{body}", "--id-header", "X-Event", "-H", "X-Event: e1", "-H", "X-Signature: 00"]);
  assert.equal(generic.code, 3);
});

test("list shows what listen saved, and replay keeps a signed message id", async () => {
  const empty = await run(["list"]);
  assert.equal(empty.code, 0);
  assert.match(empty.out, /There are no captures in \.hookwhy/);
  assert.deepEqual(JSON.parse((await run(["list", "--json"])).out), []);

  const child = start(["listen", "--port", "0"]);
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  const received = [];
  const app = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    received.push({ headers: req.headers, body: Buffer.concat(chunks) });
    res.writeHead(200).end("ok");
  });
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  try {
    for (let i = 0; i < 400 && !/Listening on/.test(out); i++) await new Promise((r) => setTimeout(r, 25));
    const port = Number(/127\.0\.0\.1:(\d+)/.exec(out)[1]);
    const old = Math.floor(Date.now() / 1000) - 3600;
    const post = (path, headers, body) => fetch(`http://127.0.0.1:${port}${path}`, { method: "POST", headers: { ...headers, Connection: "close" }, body });
    await post("/svix", headersFor("svix", BODY, { t: old }), BODY);
    await new Promise((r) => setTimeout(r, 20));
    await post("/unknown", {}, "x");
    await writeFile(join(dir, ".hookwhy", "notes.json"), "{}");
    await writeFile(join(dir, ".hookwhy", "20200101T000000Z-abcdef.json"), "not json");

    const rows = JSON.parse((await run(["list", "--json"])).out);
    assert.deepEqual(rows.map((r) => [r.method, r.path, r.bytes, r.scheme]), [["POST", "/svix", Buffer.byteLength(BODY), "svix"], ["POST", "/unknown", 1, null]]);
    const listed = await run(["list"]);
    assert.equal(listed.code, 0);
    const lines = listed.out.trim().split("\n");
    assert.match(lines[0], new RegExp(`^${rows[0].id}  ${rows[0].receivedAt}  POST /svix  15 bytes  Svix$`));
    assert.match(lines[1], /POST \/unknown {2}1 byte {2}sender not recognised$/);
    assert.match(lines.at(-1), /2 captures in \.hookwhy, oldest first/);
    assert.match((await run(["list", "--dir", "elsewhere"])).out, /no captures in elsewhere/);

    // The old capture is too old as it is. Signed again it passes, with the id that arrived.
    const env = { S: SECRETS.svix };
    assert.equal((await run(["verify", "--capture", rows[0].id, "--secret-env", "S"], { env })).code, 1);
    const sent = await run(["replay", rows[0].id, "--to", `http://127.0.0.1:${app.address().port}/hook`, "--resign", "--secret-env", "S"], { env });
    assert.equal(sent.code, 0, sent.err);
    const again = received.at(-1);
    assert.equal(again.headers["svix-id"], MESSAGE_ID);
    assert.notEqual(again.headers["svix-timestamp"], String(old));
    assert.equal((await explain({ scheme: "svix", secret: SECRETS.svix, body: new Uint8Array(again.body), headers: again.headers })).status, "valid");

    // The received side of compare can be a capture.
    await writeFile(join(dir, "sent"), BODY);
    assert.equal((await run(["compare", "--sent-file", "sent", "--capture", rows[0].id])).code, 0);
    assert.equal((await run(["compare", "--sent-file", "sent", "--capture", "latest"])).code, 1);
  } finally {
    child.kill("SIGINT");
    app.close();
  }
});
