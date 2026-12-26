# hookwhy

Find out **why** a webhook signature does not match.

Start with a request whose signature already failed. hookwhy tries the known causes one by one and names the one that reproduces the signature: parsed JSON, a lost newline, hex instead of base64, a stray space in the secret, and more. It also shows the exact bytes that were signed, and it can save a real webhook on your machine and send it again.

**[Try it in your browser](https://ragnar-lothbrok.github.io/hookwhy/)**. Your secret stays in the page.

```
$ hookwhy verify --body-file body.json --secret-env STRIPE_WEBHOOK_SECRET \
    -H "Stripe-Signature: $HEADER"

Stripe: NO MATCH as given. Found what reproduces the signature:

* The JSON body was parsed and written out again
  Reproduced with: compact JSON, no spaces (JavaScript JSON.stringify style)
  ...
Signed bytes (111):
  1798295924.{"id":"evt_example","type":"invoice.paid", ...
First difference from the body you gave, at byte 1:
  signed: {"id":"evt_example","type
  yours:  {\n  "id": "evt_example",
```

If nothing reproduces the signature, it says so and lists what is left to check, such as a wrong secret. It never names a cause it has not reproduced.

## For debugging, not for production

hookwhy is a debugging tool. To verify webhooks in your running app, use your provider's own library, or [hookproof](https://github.com/avzamelek/hookproof), an MIT library by another author that checks many providers with one API and returns an error code when it rejects a request. A changed body and a wrong secret both come back as an invalid signature there, which is the right answer for a verifier. hookwhy is for the next question: what changed?

## Quick start

You need Node 22 or later. The tool is not on npm, so install it from this repository:

```bash
git clone https://github.com/ragnar-lothbrok/hookwhy.git
cd hookwhy
npm install
npm link
```

Check a request:

```bash
hookwhy verify --body-file body.json --secret-env GITHUB_WEBHOOK_SECRET \
  -H "X-Hub-Signature-256: sha256=..."
```

The provider is worked out from the header name. Use `--scheme` to set it yourself.

### The secret is right, but my code still rejects it

Give the signature your code calculated. hookwhy then looks for the mistake in your code:

```bash
hookwhy verify --body-file body.json --secret-env SHOPIFY_CLIENT_SECRET \
  -H "X-Shopify-Hmac-Sha256: ..." --computed "$WHAT_MY_CODE_GOT"
```

### Catch a real request and send it again

```bash
hookwhy listen --port 4400
hookwhy replay latest --to http://localhost:3000/webhook
hookwhy verify --capture latest --secret-env SLACK_SIGNING_SECRET
```

`listen` accepts connections on 127.0.0.1 only. To get a provider's requests there, use a tunnel or the provider's own forwarding tool. Each request is saved in `.hookwhy/` with its exact body and headers, in a file only you can read. Webhooks can hold personal data, so keep that folder out of git.

`replay` sends the same bytes and headers. It refuses any address that is not on your computer unless you add `--allow-remote`. Stripe and Slack signatures are too old after five minutes; `--resign` signs the request again with the current time.

### Get code that works

```bash
hookwhy fix --scheme stripe --framework express
```

Frameworks: Express, Fastify, Next.js route handlers, AWS Lambda (Node), Flask, Django, FastAPI.

## Supported schemes

| Scheme | Header | What is signed | Written as | Docs |
| --- | --- | --- | --- | --- |
| Stripe | `Stripe-Signature` | `{timestamp}.{body}` | hex, after `v1=` | [Stripe](https://docs.stripe.com/webhooks#verify-manually) |
| GitHub | `X-Hub-Signature-256` | `{body}` | hex, after `sha256=` | [GitHub](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) |
| Shopify | `X-Shopify-Hmac-Sha256` or `Shopify-Hmac-Sha256` | `{body}` | base64 | [Webhooks](https://shopify.dev/docs/apps/build/webhooks/verify-deliveries), [Events](https://shopify.dev/docs/apps/build/events/verify-deliveries) |
| Razorpay | `X-Razorpay-Signature` | `{body}` | hex | [Razorpay](https://razorpay.com/docs/webhooks/validate-test/) |
| Slack | `X-Slack-Signature` | `v0:{timestamp}:{body}` | hex, after `v0=` | [Slack](https://docs.slack.dev/authentication/verifying-requests-from-slack) |
| Generic | you choose | you choose | hex or base64 | HMAC with SHA-1, 256, 384 or 512 |

All of the named providers use HMAC-SHA256.

## Causes it can find

- **Body:** JSON parsed and written again (spacing, indentation, escapes, sorted keys), newlines added, lost or converted, character set changes, a byte order mark, base64 or double-encoded bodies, form fields encoded again, an empty body, `[object Object]`.
- **Secret:** extra or missing whitespace, quotes, a variable name left in front, the `whsec_` prefix added or removed, decoding that should not happen, an empty or `undefined` secret.
- **Signature:** hex and base64 mixed up, upper-case hex, a missing or extra prefix, the old GitHub SHA-1 header, Stripe's `v0` value, another hash algorithm.
- **Timestamp:** expired or in the future, milliseconds, your own clock (up to five minutes off), a time taken from the body, a missing timestamp or separator.

It looks for one cause first, then two together. How the signature is written and an expired timestamp are found on top of those.

## Limits

- It cannot tell a wrong secret from a body that was changed in an unknown way. Both look the same from outside, so it lists both.
- Some changes cannot be undone: reordered keys (unless the sender sorted them), `1.0` turned into `1`, or missing data.
- A reproduced cause tells you which change explains the signature. It does not tell you which line or proxy made that change.
- When two changes give the same bytes, it shows one and lists the other.
- For bodies over 1 MB it looks for one cause only.
- Schemes that use public keys, such as Discord or PayPal, are not supported.
- Stripe may add `secret` and `payload` entries to its header. They are not signed, so hookwhy uses them as hints only.
- Pasting a body into the web page turns CRLF into LF. Use a file or base64 when exact bytes matter.

## Privacy

The web page is one HTML file with its script and style inside. Its content security policy allows only that script and blocks requests made by code. The secret is not stored or put in the address, and the fields are cleared when you leave. You can save the page and use it offline. GitHub Pages hosts it, so GitHub sees the page visit itself.

On the command line, prefer `--secret-env` or `--secret-file`. A secret passed with `--secret` ends up in your shell history.

## Development

```bash
npm install
npm test
```

The tests use the published examples from GitHub's and Slack's docs, Razorpay's Node library and the HMAC RFCs. Stripe and Shopify do not publish a full example with a secret, so those are tested with signatures made separately with `node:crypto`. Every scheme is run against the body, secret and coding mistakes above. The printed code is run inside each framework; the Python ones are skipped unless Flask, Django and FastAPI (with httpx) are installed.

To add a scheme, start with `src/core/schemes.ts`.

## Licence

[MIT](LICENSE). hookwhy is not affiliated with any of the providers named here.
