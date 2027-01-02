import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { crc32 as nodeCrc } from "node:zlib";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { detectScheme, explain, resolveScheme, sign } from "../dist/core/index.js";
import { buf, NOW } from "./helpers.mjs";

const bytes = (text) => new Uint8Array(buf(text));
const raw = (key) => key.export({ format: "der", type: "spki" }).subarray(-32);
const result = async (input) => {
  const r = await explain({ now: NOW, ...input, body: bytes(input.body) });
  return [r.status, ...(r.explanation?.causes.map((c) => c.id) ?? [])];
};

test("SendGrid: the example in the tests of its own library", async () => {
  const input = {
    scheme: "sendgrid",
    secret: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE83T4O/n84iotIvIW4mdBgQ/7dAfSmpqIM8kF9mN1flpVKS3GRqe62gw+2fNNRaINXvVpiglSI8eNEc6wEA3F+g==",
    signature: "MEUCIGHQVtGj+Y3LkG9fLcxf3qfI10QysgDWmMOVmxG0u6ZUAiEAyBiXDWzM+uOe5W0JuG+luQAbPIqHh89M15TluLtEZtM=",
    timestamp: "1600112502",
    body: `${JSON.stringify([{ email: "hello@world.com", event: "dropped", reason: "Bounced Address", sg_event_id: "ZHJvcC0xMDk5NDkxOS1MUnpYbF9OSFN0T0doUTRrb2ZTbV9BLTA", sg_message_id: "LRzXl_NHStOGhQ4kofSm_A.filterdrecv-p3mdw1-756b745b58-kmzbl-18-5F5FC76C-9.0", "smtp-id": "<LRzXl_NHStOGhQ4kofSm_A@ismtpd0039p1iad1.sendgrid.net>", timestamp: 1600112492 }])}\r\n`,
  };
  assert.deepEqual(await result(input), ["valid"]);
  // The library's tests warn about the last two bytes, which are easily lost.
  assert.deepEqual(await result({ ...input, body: input.body.trim() }), ["explained", "newline"]);
  assert.deepEqual(await result({ ...input, body: input.body.replace("hello", "hullo") }), ["unexplained"]);
  const pem = `-----BEGIN PUBLIC KEY-----\n${input.secret.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----\n`;
  assert.deepEqual(await result({ ...input, secret: pem }), ["valid"]);
  assert.deepEqual(await result({ ...input, secret: pem.replace(/\n/g, "\\n") }), ["explained", "secret-decoding"]);
});

const SPEC = {
  scheme: "standardwebhookskey",
  secret: "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=",
  endpoint: "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb",
  headers: { "webhook-id": "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W", "webhook-timestamp": "1674087231", "webhook-signature": "v1,K5oZfzN95Z9UVu1EsfQmfVNQhnkZ2pj9o9NDN/H/pI4= v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==" },
  body: '{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}',
  now: 1674087231,
};
test("Standard Webhooks with a public key: the example in the specification", async () => {
  assert.deepEqual(await result(SPEC), ["valid"]);
  assert.deepEqual(await result({ ...SPEC, now: SPEC.now + 301 }), ["outside-tolerance", "timestamp-expired"]);
  assert.deepEqual(await result({ ...SPEC, body: JSON.stringify(JSON.parse(SPEC.body), null, 2) }), ["explained", "json-reserialised"]);
  assert.deepEqual(await result({ ...SPEC, endpoint: "ep_other" }), ["unexplained"]);
  const missing = await explain({ ...SPEC, endpoint: undefined, body: bytes(SPEC.body) });
  assert.equal(missing.status, "cannot-check");
  assert.match(missing.problem, /endpoint id is missing/);
  // With both kinds of entry the shared secret is assumed. With v2a alone there is only one choice.
  assert.equal(detectScheme(SPEC.headers), "standardwebhooks");
  const only = { ...SPEC.headers, "webhook-signature": SPEC.headers["webhook-signature"].split(" ")[1] };
  assert.equal(detectScheme(only), "standardwebhookskey");
  const wrong = await explain({ scheme: "standardwebhooks", secret: "whsec_YWJj", headers: only, body: bytes(SPEC.body) });
  assert.match(wrong.problem, /standardwebhookskey/);
});

test("Discord: signed here with a throwaway key", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const body = '{"type":1,"name":"Zoë"}';
  const input = {
    scheme: "discord", secret: raw(publicKey).toString("hex"), body,
    headers: { "X-Signature-Ed25519": nodeSign(null, buf(`${NOW}${body}`), privateKey).toString("hex"), "X-Signature-Timestamp": String(NOW) },
  };
  assert.equal(detectScheme(input.headers), "discord");
  assert.deepEqual(await result(input), ["valid"]);
  assert.deepEqual(await result({ ...input, body: '{ "type": 1, "name": "Zoë" }' }), ["explained", "json-reserialised"]);
  assert.deepEqual(await result({ ...input, secret: ` ${input.secret}\n` }), ["explained", "secret-whitespace"]);
  assert.deepEqual(await result({ ...input, secret: `"${input.secret}"` }), ["explained", "secret-quotes"]);
  assert.deepEqual(await result({ ...input, secret: `DISCORD_PUBLIC_KEY=${input.secret}` }), ["explained", "secret-prefix"]);
  assert.deepEqual(await result({ ...input, headers: { ...input.headers, "X-Signature-Timestamp": String(NOW + 2) } }), ["explained", "timestamp-value"]);
  const base64 = Buffer.from(input.headers["X-Signature-Ed25519"], "hex").toString("base64");
  assert.deepEqual(await result({ ...input, signature: base64 }), ["explained", "signature-encoding"]);
  const other = raw(generateKeyPairSync("ed25519").publicKey).toString("hex");
  assert.deepEqual(await result({ ...input, secret: other }), ["unexplained"]);
  assert.deepEqual(await result({ ...input, secret: other, otherSecrets: [input.secret] }), ["explained", "secret-other"]);

  const token = await explain({ ...input, secret: "a bot token", body: bytes(body) });
  assert.equal(token.status, "cannot-check");
  assert.match(token.problem, /cannot be read as a public key.*64 hex digits, not the bot token/);
  const report = await explain({ ...input, computed: "abc", body: bytes(body), now: NOW });
  assert.equal(report.expected.signature, undefined);
  assert.match(report.notes.join(), /cannot calculate the signature/);
  await assert.rejects(sign(resolveScheme("discord"), input.secret, bytes(body)), /only it has/);
});

// A certificate has to come from somewhere. openssl makes one that lasts a day and is thrown away.
const dir = mkdtempSync(join(tmpdir(), "hookwhy-cert-"));
after(() => rmSync(dir, { recursive: true, force: true }));
for (const [name, extra] of [["version 3", ["-addext", "subjectAltName=DNS:example.com"]], ["plain", []]])
  test(`PayPal: a ${name} certificate, the checksum and the webhook id`, async () => {
    const file = join(dir, name.replace(" ", "-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.com", "-keyout", `${file}.key`, "-out", `${file}.pem`, ...extra], { stdio: "ignore" });
    const certificate = readFileSync(`${file}.pem`, "utf8");
    const body = '{"id":"WH-EXAMPLE","resource":{"amount":"10.00"}}';
    const time = "2023-11-14T22:13:20Z";
    const input = {
      scheme: "paypal", secret: certificate, endpoint: "WEBHOOK-EXAMPLE", body,
      headers: { "paypal-transmission-id": "tx-example", "paypal-transmission-time": time, "paypal-transmission-sig": nodeSign("sha256", buf(`tx-example|${time}|WEBHOOK-EXAMPLE|${nodeCrc(buf(body))}`), readFileSync(`${file}.key`)).toString("base64") },
    };
    assert.equal(detectScheme(input.headers), "paypal");
    assert.deepEqual(await result(input), ["valid"]);
    assert.deepEqual(await result({ ...input, secret: createPublicKey(certificate).export({ format: "pem", type: "spki" }) }), ["valid"]);
    assert.deepEqual(await result({ ...input, body: `${body}\n` }), ["explained", "newline"]);
    assert.deepEqual(await result({ ...input, body: body.replace("10.00", "99.00") }), ["unexplained"]);
    assert.deepEqual(await result({ ...input, endpoint: undefined }), ["cannot-check"]);
    assert.deepEqual(await result({ ...input, secret: certificate.slice(0, 400) }), ["cannot-check"]);
  });

test("a damaged signature or key is said to be unreadable, and never matches", async () => {
  for (const signature of ["", "00", "zz".repeat(64), Buffer.alloc(63).toString("base64"), createHash("sha256").update("x").digest("hex")])
    assert.deepEqual(await result({ scheme: "discord", secret: "00".repeat(32), signature, timestamp: "1", body: "{}" }), ["cannot-check"], signature);
  for (const signature of [Buffer.from([0x30, 0x82]).toString("base64"), Buffer.from([0x30, 6, 2, 1, 1, 2, 9, 1]).toString("base64")])
    assert.deepEqual(await result({ scheme: "sendgrid", secret: "MFkw", signature, timestamp: "1", body: "{}" }), ["cannot-check"]);
});

test("a message signed without the endpoint id is named as such", async () => {
  const { createHash, sign } = await import("node:crypto");
  const { KEYED } = await import("./helpers.mjs");
  const { public: secret, private: key } = KEYED.standardwebhookskey;
  const hash = createHash("sha256").update("msg_1.1700000000.{}").digest();
  const r = await explain({ scheme: "standardwebhookskey", secret, body: bytes("{}"), id: "msg_1", timestamp: "1700000000", now: 1700000000, endpoint: "ep_1", signature: `v2a,${sign(null, hash, key).toString("base64")}` });
  assert.equal(r.status, "explained");
  assert.match(r.explanation.causes[0].change, /the endpoint id left out/);
});
