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

### Check a sender that is not listed

Describe the scheme with `--scheme generic`. In this example a made-up sender signs `{timestamp}.{body}` with HMAC-SHA512, writes it as base64 after `sha512=`, and sends the time in its own header. The body file has gained a newline, so the check fails:

```bash
echo '{"order":42}' > order.json

hookwhy verify --scheme generic --secret example-shared-secret \
  --body-file order.json \
  --signature-header X-Acme-Signature --timestamp-header X-Acme-Time \
  --algorithm sha512 --encoding base64 --prefix "sha512=" \
  --template "{timestamp}.{body}" --tolerance 300 --now 1700000060 \
  -H "X-Acme-Time: 1700000000" \
  -H "X-Acme-Signature: sha512=5axyTU1pzPjCOy39xo+FTOOhV0bfqPvbGW3PV2IEPK1X5UQL6/6nJNL9yMh6oOXGyjsyogTcAVmDwF2YfANdfQ=="
```

hookwhy answers `Reproduced with: the trailing newline removed`. `--now` is there only because the example is old; leave it out for a live request.

## Options

Run `hookwhy --help` for the same list.

### verify

| Option | Meaning |
| --- | --- |
| `--body-file FILE` | The raw body. Use `-` for standard input. |
| `--capture NAME` | A saved request in place of `--body-file` and the headers: an id, a file, or `latest`. |
| `-H`, `--header "Name: value"` | A request header. Repeat it as needed. |
| `--signature TEXT` | The signature header value, in place of `--header`. Add `--scheme`, because there is no header name to go by. |
| `--timestamp TEXT` | The timestamp header value (Slack, generic). For Stripe, the timestamp your code used, if it is not the one in the header. |
| `--computed TEXT` | The signature your own code calculated. |
| `--scheme NAME` | `stripe`, `github`, `shopify`, `razorpay`, `slack` or `generic`. Found from the headers when left out, except for `generic`. |
| `--tolerance SECONDS` | Allowed age of the timestamp. The default is 300 for Stripe and Slack, and no limit for generic. |
| `--now SECONDS` | Check as if this were the current time, in Unix seconds. Useful for old requests. |
| `--fix FRAMEWORK` | Also print working code. Takes the same names as `hookwhy fix --framework`. |
| `--full` | Print all signed bytes. Long bodies are cut at 600 bytes otherwise. |
| `--json` | Print the result as JSON. |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |

With `--json`, `status` is `valid`, `outside-tolerance`, `explained`, `unexplained` or `cannot-check`. The causes are in `explanation.causes`, and bytes are given as `{"base64": "..."}`. The secret is not printed.

### listen

| Option | Meaning |
| --- | --- |
| `--port N` | The default is 4400. `0` picks a free port. |
| `--dir DIR` | Where to save requests. The default is `.hookwhy`. |
| `--scheme NAME` | Also check each request as it arrives. Needs a secret. |
| `--tolerance SECONDS` | Allowed age of the timestamp for that check. |

### replay NAME

| Option | Meaning |
| --- | --- |
| `--to URL` | Where to send the request. Redirects are not followed. |
| `--resign` | Sign again with the current time. Needs a secret. |
| `--scheme NAME` | For `--resign`, when the headers do not show the provider. |
| `--allow-remote` | Allow an address that is not on this computer. |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |

### fix

| Option | Meaning |
| --- | --- |
| `--scheme NAME` | The scheme to write code for. |
| `--framework NAME` | `express`, `fastify`, `next`, `lambda`, `flask`, `django` or `fastapi`. |

### The secret

Give it in one of these ways to `verify`, `listen --scheme` and `replay --resign`.

| Option | Meaning |
| --- | --- |
| `--secret-env NAME` | Read it from an environment variable. |
| `--secret-file FILE` | Read it from a file, byte for byte, so a newline at the end counts. |
| `--secret TEXT` | Give it directly. It ends up in your shell history, so use it for tests only. |

### Generic scheme

These apply wherever `--scheme generic` is used.

| Option | Meaning | Default |
| --- | --- | --- |
| `--algorithm NAME` | `sha1`, `sha256`, `sha384` or `sha512` | `sha256` |
| `--encoding NAME` | `hex` or `base64` | `hex` |
| `--prefix TEXT` | Text in front of the digest, such as `sha256=` | none |
| `--template TEXT` | What is signed. Must contain `{body}` once, and may contain `{timestamp}`. | `{body}` |
| `--signature-header NAME` | The header that carries the signature | `X-Signature` |
| `--timestamp-header NAME` | The header that carries the timestamp | none |

`--help` and `--version` work on their own.

## Exit codes

| Code | `verify` | `replay` |
| --- | --- | --- |
| 0 | The signature matches | The server answered with a 2xx status |
| 1 | It does not match, or the timestamp is outside the allowed window | The server gave another status |
| 2 | Wrong usage, or a file that cannot be read | Wrong usage, a refused address, or no connection |
| 3 | Cannot check: the signature is missing or cannot be read | not used |

## Use it from code

The search is also available as a JavaScript module with types. It is not on npm, so install it from GitHub:

```bash
npm install github:ragnar-lothbrok/hookwhy
```

```js
import { explain, utf8 } from "hookwhy";

const report = await explain({
  scheme: "github",
  secret: "It's a Secret to Everybody",
  body: utf8("Hello, World!\n"), // a Uint8Array with the raw bytes
  headers: {
    "X-Hub-Signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
  },
});

console.log(report.status); // "explained"
console.log(report.explanation.causes[0].change); // "the trailing newline removed"
```

`explain` takes the same inputs as `verify`: `scheme`, `secret`, `body`, `headers`, `signature`, `timestamp`, `computed`, `now`, `toleranceSeconds`, and `generic` with the settings above. `snippet`, `sign`, `detectScheme` and `resolveScheme` are exported as well. This is version 0.1, so names may still change. Use it in tests and debugging tools, not to accept requests in production.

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

The tests use the published examples from GitHub's and Slack's docs, Razorpay's Node library and the HMAC RFCs. Stripe and Shopify do not publish a full example with a secret, so those are tested with signatures made separately with `node:crypto`. Every scheme is run against the body, secret and coding mistakes above. The printed code is run for every framework.

The three Python framework tests need Flask, Django and FastAPI. They are skipped when those are not installed, and the summary shows them as skipped. To run them too:

```bash
python3 -m venv .venv
.venv/bin/pip install flask django fastapi httpx
npm test
```

GitHub Actions installs them and runs everything on Node 22 and 24 for each push.

To add a scheme, start with `src/core/schemes.ts`.

## Licence

[MIT](LICENSE). hookwhy is not affiliated with any of the providers named here.
