# hookproof

Find out **why** a webhook signature does not match.

Webhook libraries tell you that a signature is wrong and stop there. hookproof takes the request you received, tries the usual mistakes, and names the one that reproduces the signature. It also shows the exact bytes that were signed.

**[Try it in your browser](https://ragnar-lothbrok.github.io/hookproof/)**. Your secret stays in the page.

```
$ hookproof verify --body-file body.json --secret-env STRIPE_WEBHOOK_SECRET \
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

## Quick start

You need Node 22 or later. The tool is not on npm, so install it from this repository:

```bash
git clone https://github.com/ragnar-lothbrok/hookproof.git
cd hookproof
npm install
npm link
```

> The npm package called `hookproof` is a different project, by another author, for verifying webhooks in code. `npm install hookproof` does not install this tool.

Check a request:

```bash
hookproof verify --body-file body.json --secret-env GITHUB_WEBHOOK_SECRET \
  -H "X-Hub-Signature-256: sha256=..."
```

The provider is worked out from the header name. Use `--scheme` to set it yourself.

### The secret is right, but my code still rejects it

Give the signature your code calculated. hookproof then looks for the mistake in your code:

```bash
hookproof verify --body-file body.json --secret-env SHOPIFY_CLIENT_SECRET \
  -H "X-Shopify-Hmac-Sha256: ..." --computed "$WHAT_MY_CODE_GOT"
```

### Catch a real request and send it again

```bash
hookproof listen --port 4400
hookproof replay latest --to http://localhost:3000/webhook
hookproof verify --capture latest --secret-env SLACK_SIGNING_SECRET
```

`listen` accepts connections on 127.0.0.1 only. To get a provider's requests there, use a tunnel or the provider's own forwarding tool. Each request is saved in `.hookproof/` with its exact body and headers, in a file only you can read. Webhooks can hold personal data, so keep that folder out of git.

`replay` sends the same bytes and headers. It refuses any address that is not on your computer unless you add `--allow-remote`. Stripe and Slack signatures are too old after five minutes; `--resign` signs the request again with the current time.

### Get code that works

```bash
hookproof fix --scheme stripe --framework express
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
- Stripe may add `secret` and `payload` entries to its header. They are not signed, so hookproof uses them as hints only.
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

[MIT](LICENSE). hookproof is not affiliated with any of the providers named here.
