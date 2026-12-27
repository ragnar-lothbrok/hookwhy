import assert from "node:assert/strict";
import { test } from "node:test";
import { detectScheme, explain, utf8 } from "../dist/core/index.js";

test("GitHub: the example in its docs", async () => {
  const headers = { "X-Hub-Signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17" };
  assert.equal(detectScheme(headers), "github");
  const r = await explain({ scheme: "github", secret: "It's a Secret to Everybody", body: utf8("Hello, World!"), headers });
  assert.equal(r.status, "valid");
});

const SLACK_BODY =
  "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";

test("Slack: the example in its docs", async () => {
  const input = {
    scheme: "slack",
    secret: "8f742231b10e8888abcd99yyyzzz85a5",
    body: utf8(SLACK_BODY),
    headers: {
      "X-Slack-Signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503",
      "X-Slack-Request-Timestamp": "1531420618",
    },
  };
  assert.equal((await explain({ ...input, now: 1531420618 })).status, "valid");
  const late = await explain({ ...input, now: 1531420618 + 301 });
  assert.equal(late.status, "outside-tolerance");
  assert.deepEqual(late.explanation.causes.map((c) => c.id), ["timestamp-expired"]);
});

test("Razorpay: the example in the tests of its Node library", async () => {
  const r = await explain({
    scheme: "razorpay",
    secret: "123456",
    body: utf8('{"a":1,"b":2,"c":{"d":3}}'),
    signature: "2fe04e22977002e6c7cb553adab8b460cb9e2a4970d5953cb27a8472752e3bbc",
  });
  assert.equal(r.status, "valid");
});

// RFC 4231 and RFC 2202, test case 2.
const RFC = {
  sha1: "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
  sha256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  sha384: "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
  sha512: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
};
for (const [algorithm, signature] of Object.entries(RFC)) {
  test(`Generic HMAC: RFC test case for ${algorithm}`, async () => {
    const r = await explain({ scheme: "generic", secret: "Jefe", body: utf8("what do ya want for nothing?"), signature, generic: { algorithm } });
    assert.equal(r.status, "valid");
  });
}

test("Stripe: the header layout in its docs, with extra entries and two v1 values", async () => {
  // Stripe publishes the layout but no secret and body to go with it.
  const { mac } = await import("./helpers.mjs");
  const t = 1798765432;
  const secret = "whsec_example_not_a_real_secret";
  const v1 = mac({ key: secret, message: `${t}.{}` });
  const signature = `t=${t},v1=${"0".repeat(64)},v1=${v1},v0=${"1".repeat(64)},secret=whsec_***PzVt,destination=we_example,payload=a25aefc6`;
  const r = await explain({ scheme: "stripe", secret, body: utf8("{}"), signature, now: t });
  assert.equal(r.status, "valid");
});

test("Svix: the example in its docs", async () => {
  const input = {
    scheme: "svix",
    secret: "whsec_plJ3nmyCDGBKInavdOK15jsl",
    body: utf8('{"event_type":"ping","data":{"success":true}}'),
    headers: { "svix-id": "msg_loFOjxBNrRLzqYUf", "svix-timestamp": "1731705121", "svix-signature": "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=" },
  };
  assert.equal(detectScheme(input.headers), "svix");
  assert.equal((await explain({ ...input, now: 1731705121 })).status, "valid");
  assert.equal((await explain({ ...input, now: 1731705121 + 301 })).status, "outside-tolerance");
});

test("Standard Webhooks: the example in the tests of its JavaScript library", async () => {
  // A published test value, not a live secret. It is put together here so that secret scanners leave it alone.
  const secret = ["whsec", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"].join("_");
  const headers = { "webhook-id": "msg_p5jXN8AQM9LWM0D4loKWxJek", "webhook-timestamp": "1614265330", "webhook-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" };
  assert.equal(detectScheme(headers), "standardwebhooks");
  const r = await explain({ scheme: "standardwebhooks", secret, body: utf8('{"test": 2432232314}'), headers, now: 1614265330 });
  assert.equal(r.status, "valid");
  assert.equal(new TextDecoder().decode(r.explanation.signedBytes), 'msg_p5jXN8AQM9LWM0D4loKWxJek.1614265330.{"test": 2432232314}');
  // The library also takes the secret without whsec_ in front.
  assert.equal((await explain({ scheme: "standardwebhooks", secret: secret.slice(6), body: utf8('{"test": 2432232314}'), headers, now: 1614265330 })).status, "valid");
});

test("Paddle: the header layout in its docs", async () => {
  // Paddle publishes this header but no secret and body to go with it, so it can be read but not matched.
  const { mac } = await import("./helpers.mjs");
  const headers = { "Paddle-Signature": "ts=1671552777;h1=eb4d0dc8853be92b7f063b9f3ba5233eb920a09459b6e6b2c26705b4364db151" };
  assert.equal(detectScheme(headers), "paddle");
  const read = await explain({ scheme: "paddle", secret: "pdl_ntfset_example_not_a_real_secret", body: utf8("{}"), headers, now: 1671552777 });
  assert.equal(read.status, "unexplained");
  assert.equal(new TextDecoder().decode(read.expected.signedBytes), "1671552777:{}");
  // Two h1 values, as Paddle says it may send while a secret is changed.
  const secret = "pdl_ntfset_example_not_a_real_secret";
  const h1 = mac({ key: secret, message: "1671552777:{}" });
  const r = await explain({ scheme: "paddle", secret, body: utf8("{}"), signature: `ts=1671552777;h1=${"0".repeat(64)};h1=${h1}`, now: 1671552777 });
  assert.equal(r.status, "valid");
});
