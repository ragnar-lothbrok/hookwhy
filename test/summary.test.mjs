import assert from "node:assert/strict";
import { test } from "node:test";
import { explain, reportText } from "../dist/core/index.js";
import { buf, headersFor, NOW, SCHEMES, SECRETS, TWILIO, twilioSignature } from "./helpers.mjs";

const BODY = '{"customer":"Zoë","amount":4200}';

test("the report names the cause and holds no secret, body or signature", async () => {
  for (const scheme of SCHEMES) {
    const headers = headersFor(scheme, BODY);
    // Each of these makes the tool talk about the secret or the body.
    const inputs = [
      { secret: SECRETS[scheme], body: BODY.replace(":", ": "), want: "parsed and written out again" },
      { secret: `${SECRETS[scheme]}\n`, body: BODY },
      { secret: `MY_SECRET=${SECRETS[scheme]}`, body: BODY },
      { secret: "another-made-up-secret", body: BODY, want: "no known cause" },
      { secret: SECRETS[scheme], body: BODY, want: "The signature matches." },
    ];
    for (const { secret, body, want } of inputs) {
      const report = await explain({ scheme, secret, body: new Uint8Array(buf(body)), headers, now: NOW, computed: "00".repeat(32) });
      const text = reportText(report, [secret]);
      if (want) assert.ok(text.includes(want), `${scheme}: ${want}\n${text}`);
      for (const word of [secret.trim(), SECRETS[scheme], "another-made-up-secret", "Zoë", "4200", ...Object.values(headers), report.expected?.signature].filter(Boolean)) {
        // A timestamp is not private, and some headers hold only that.
        if (word !== String(NOW)) assert.ok(!text.includes(word), `${scheme} report holds ${word}\n${text}`);
      }
    }
  }
});

test("an address given to hide is taken out of the wording", async () => {
  const form = "Body=hi";
  const wrong = "https://inside.example.com/sms?a=1";
  const report = await explain({ scheme: "twilio", secret: TWILIO.secret, url: wrong, body: new Uint8Array(buf(form)), signature: twilioSignature("http://inside.example.com/sms?a=1", form), now: NOW });
  assert.equal(report.status, "explained");
  assert.ok(!reportText(report, [TWILIO.secret, wrong]).includes(wrong));
  const bad = await explain({ scheme: "twilio", secret: "x", url: "inside/sms", body: new Uint8Array(), signature: twilioSignature(wrong, form), now: NOW });
  assert.match(reportText(bad), /inside\/sms/);
  assert.match(reportText(bad, ["inside/sms"]), /not a full address: \[left out\]/);
});
