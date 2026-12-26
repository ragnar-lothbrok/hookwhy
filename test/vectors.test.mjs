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
