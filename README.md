# hookwhy

Find out **why** a webhook signature does not match. hookwhy is a free debugging tool for developers who receive webhooks from Stripe, GitHub, Shopify, Razorpay, Slack, Svix, Paddle, Twilio, Square, HubSpot, Zoom, Meta, Discord, PayPal or any sender that signs with HMAC, and whose signature verification fails.

You give it a request whose check already failed. It tries the known causes one by one and names the one that reproduces the signature: parsed JSON, a lost newline, hex instead of base64, a stray space in the secret, and more.

**[Try it in your browser](https://ragnar-lothbrok.github.io/hookwhy/)**. Your secret stays in the page.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/desktop-dark.png">
  <img alt="The web page after a check of a made-up request: a wax seal broken in two, the cause, and the first differing byte under a loupe." src="docs/screenshots/desktop-light.png">
</picture>

Each seal is drawn from the two signatures, one mark for each byte. The outer ring is the signature that arrived and the inner ring is the one your input gives. When they are equal, the rings mirror each other and the seal is whole.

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

## How to use it

The quickest way is the [web page](https://ragnar-lothbrok.github.io/hookwhy/): choose the sender, paste the secret, the signature header and the raw body, and press "Find the cause". For the command line, follow [Run it locally](#run-it-locally) once, then pick what you need:

| You have | Run | More |
| --- | --- | --- |
| A request whose signature fails | `hookwhy verify --body-file body.json --secret-env MY_SECRET -H "Header: value"` | [Options of verify](#verify) |
| The right secret, but your code still rejects it | the same, with `--computed "$WHAT_MY_CODE_GOT"` | [Your own code](#the-secret-is-right-but-my-code-still-rejects-it) |
| The request as a curl command or raw HTTP | `hookwhy verify --request-file request.txt --secret-env MY_SECRET` | [A whole request](#check-a-request-you-can-copy-whole) |
| A sender that should reach your app, while you watch | `hookwhy listen --forward http://127.0.0.1:3000` | [Catch a request](#catch-a-real-request-and-send-it-again) |
| No copy of the exact request yet | `hookwhy listen`, then `hookwhy verify --capture latest --secret-env MY_SECRET` | [Catch a request](#catch-a-real-request-and-send-it-again) |
| A Twilio request | `hookwhy verify --body-file form.txt --url https://example.com/sms --secret-env TWILIO_AUTH_TOKEN -H "X-Twilio-Signature: ..."` | [Senders that sign the address](#check-a-sender-that-signs-the-address-such-as-twilio) |
| A Discord, SendGrid or PayPal request | the same, with the public key or certificate as the secret | [Private keys](#check-a-sender-that-signs-with-a-private-key-such-as-discord) |
| An old and a new secret | add `--other-secret-env OLD_SECRET` | [Two secrets](#the-secret-was-changed-and-i-have-both) |
| The body as sent and as received | `hookwhy compare --sent-file sent.txt --received-file received.txt` | [Compare](#see-how-two-copies-of-a-body-differ) |
| A handler still to write | `hookwhy fix --scheme stripe --framework express` | [Code that works](#get-code-that-works) |
| A sender that is not in the list | `--scheme generic` with a template | [Other senders](#check-a-sender-that-is-not-listed) |

**How to read the answer.** The first line says match or no match. Each `*` line is a cause, with the change that was made to reproduce the signature, what it means and how to fix it. `Signed bytes` is exactly what the sender signed. If there is no cause, `What is left` lists what to check by hand.

**If it finds nothing:** check first that the body is the raw one, saved by `hookwhy listen` or taken from the sender's log, and not copied from a pretty-printed view. Then check that the secret belongs to this endpoint and to this mode (test or live).

## Contents

- [Architecture and design](#architecture-and-design)
- [Run it locally](#run-it-locally)
- [What it does](#what-it-does)
- [More ways to use it](#more-ways-to-use-it)
- [Options](#options) and [exit codes](#exit-codes)
- [Use it from code](#use-it-from-code)
- [Supported schemes](#supported-schemes), [causes it can find](#causes-it-can-find) and [limits](#limits)
- [Privacy](#privacy)
- [Development](#development)

## Architecture and design

hookwhy has no server and no database. One core module does the work, and it runs in two places: inside the web page in your browser, and inside the command line tool on your computer.

### Architecture

![The parts of hookwhy and what talks to what](docs/diagrams/architecture.svg)

Editable in draw.io: [architecture.drawio](docs/diagrams/architecture.drawio).

Nothing leaves the browser. The page's security policy has `default-src 'none'` and `connect-src 'none'`, so its code cannot make a request, and the page keeps nothing in storage. The only arrow into the page after it loads is a file you choose yourself.

| Part | What it does | Code |
| --- | --- | --- |
| Core module | Reads the signature, tries the known changes, compares HMACs, builds the report, compares two bodies, writes the framework code. Uses Web Crypto, so the same code runs in Node and in the browser. No runtime dependencies. | `src/core/` |
| Command line tool | Reads options, files and secrets, calls the core, prints the result and sets the exit code. | `src/cli/main.ts`, `src/cli/print.ts` |
| Local listener | Accepts requests on 127.0.0.1 only and saves each one. There is no option to listen on another address. | `src/cli/listen.ts` |
| Capture files | One JSON file per saved request, readable by your user only. | `src/cli/capture.ts` |
| Replay | Sends a saved request again. Refuses an address that is not on this computer unless `--allow-remote` is given. | `src/cli/replay.ts` |
| Web page | A form around the core. Built into one file with its script and style inside. | `web/`, built by `scripts/build-web.mjs` into `site/index.html` |
| Diagrams | Each one as a draw.io file and as the picture shown here, both written by one script. | `docs/diagrams/`, written by `scripts/draw-diagrams.mjs` |
| Reference pages | Plain HTML and CSS with no script. Copied next to the page by the build. | `docs/` |
| Local page server | Serves `site/` on 127.0.0.1 for `npm run serve`. | `scripts/serve-site.mjs` |
| GitHub Actions and Pages | Run the tests on each push, then publish `site/`. Outside the project. | `.github/workflows/ci.yml` |
| Webhook sender | Stripe, GitHub and the others. hookwhy never contacts them. Their requests reach `listen` only through a tunnel or forwarding tool that you run. | not part of the project |

### Main flows

Checking a signature, from the command line or the page:

![How one check works, from the inputs to one of four answers](docs/diagrams/how-a-check-works.svg)

Editable in draw.io: [how-a-check-works.drawio](docs/diagrams/how-a-check-works.drawio). The same flow, call by call:

```mermaid
sequenceDiagram
  actor Dev as Developer
  participant UI as Command line or web page
  participant Core as Core module
  participant Crypto as Web Crypto

  Dev->>UI: secret, raw body, headers
  UI->>Core: explain(input)
  Core->>Core: pick the scheme, read the signature header into digests
  Core->>Crypto: HMAC of the body as given
  Crypto-->>Core: digest
  alt digest equals the signature
    Core-->>UI: status valid, or outside-tolerance when the timestamp is too old
  else no match
    loop one change, then two changes together
      Core->>Core: change the body, the secret, the address or the message
      Core->>Crypto: HMAC of the changed input
      Crypto-->>Core: digest
    end
    alt a changed input gives the signature exactly
      Core-->>UI: status explained, with causes and signed bytes
    else nothing gives it
      Core-->>UI: status unexplained, with what is left to check
    end
  end
  UI-->>Dev: result, fix, and code for a framework
```

Saving a real request and sending it again:

```mermaid
sequenceDiagram
  actor Dev as Developer
  participant Sender as Webhook sender or curl
  participant Listen as hookwhy listen
  participant Files as Capture files
  participant Replay as hookwhy replay
  participant App as Local app

  Dev->>Listen: hookwhy listen
  Sender->>Listen: POST to 127.0.0.1
  Listen->>Files: write headers and body, byte for byte
  Listen-->>Sender: 200 captured
  Dev->>Replay: hookwhy replay latest --to URL
  Replay->>Files: read the capture
  Replay->>Replay: check that the address is on this computer
  opt with --resign
    Replay->>Replay: sign again with the current time
  end
  Replay->>App: the same bytes and headers
  App-->>Replay: status
  Replay-->>Dev: status and exit code
```

### Data model

There is no database. These are the structures the code works with. The field names are the ones in the code and in the JSON output.

```mermaid
classDiagram
  class VerifyInput {
    scheme : SchemeId
    secret : string
    otherSecrets : list of string
    body : bytes
    headers : map of string
    signature : string
    timestamp : string
    id : string
    endpoint : string
    url : string
    computed : string
    now : number
    toleranceSeconds : number
    generic : GenericOptions
  }
  class Scheme {
    id : SchemeId
    name : string
    signatureHeader : string
    timestampHeader : string
    milliseconds : boolean
    idHeader : string
    layout : HeaderLayout
    secretKey : string
    publicKey : PublicKeyKind
    hashFirst : boolean
    endpointName : string
    algorithm : Algorithm
    encoding : hex or base64
    prefix : string
    template : string
    toleranceSeconds : number
    secretName : string
    otherHeaders : list of other header names
    docs : list of links
  }
  class Report {
    status : Status
    scheme : Scheme
    explanation : Explanation
    expected : signedBytes and sometimes signature
    notes : list of string
    remaining : list of string
    tried : combinations and kinds
    computed : status and Explanation
    problem : string
  }
  class Explanation {
    causes : list of Cause
    signedBytes : bytes
    signedBody : bytes
    secretChanged : boolean
    secretIndex : number
    bodyDiffersAt : number
  }
  class Cause {
    id : CauseId
    title : string
    change : string
    meaning : string
    fix : string
    sameAs : list of string
  }
  class Capture {
    version : 1
    id : string
    receivedAt : string
    method : string
    path : string
    headers : list of name and value pairs
    bodyBase64 : string
  }
  class Comparison {
    same : boolean
    sentLength : number
    receivedLength : number
    differences : list of Difference
    aligned : boolean
    explainedBy : list of KnownChange
  }
  class Difference {
    sentAt : number
    receivedAt : number
    sent : bytes
    received : bytes
  }
  class KnownChange {
    id : CauseId
    title : string
    change : string
    appliedTo : received or sent
    fix : string
  }

  VerifyInput --> Scheme : names one by id
  Report --> Scheme : used
  Report --> Explanation : zero to two
  Explanation --> Cause : zero or more
  Capture ..> VerifyInput : gives headers and body
  Comparison --> Difference : zero or more
  Comparison --> KnownChange : zero or more
  KnownChange ..> Cause : same ids and wording
```

A `Report` can hold two explanations: one for the signature in the request, and one under `computed` for the signature your own code calculated.

Where state is kept:

- **In memory only**, for everything except captures. A check starts from its inputs and keeps nothing afterwards.
- **Capture files** are the only thing written to disk. `listen` writes one JSON file per request into `.hookwhy/` (or `--dir`), named after the capture id, with file mode 0600 in a folder with mode 0700. The body is base64 so that every byte survives. There is no index file; `list` and `latest` read the folder.
- **The web page** keeps its fields in the page and clears them when you leave. It uses no localStorage, no cookies and nothing in the address.
- **No configuration file.** Everything is an option on the command line.

Files read: the raw body, a secret file, capture files, and the two bodies given to `compare`. Output written: text, or JSON with `--json` for `verify`, `compare` and `list`. The JSON shapes are in [docs/formats.html](docs/formats.html).

### Design decisions

- **A cause is named only when it is reproduced.** A change counts when its HMAC equals the signature byte for byte. Guesses from how the input looks go under notes, never under causes.
- **One core for the page and the command line.** It uses Web Crypto and has no runtime dependencies, so both give the same answer and there is little to audit.
- **The page cannot send anything.** Its security policy blocks every request from its code, so the promise about the secret does not rest on trust in the script.
- **The listener binds to 127.0.0.1 with no option to change it.** Exposing it is a decision you make with your own tunnel, not a flag you can set by accident.
- **Replay stays on this computer by default.** A capture holds real headers and data, so a remote address needs `--allow-remote`, and the address a name resolves to is checked as well.
- **Bodies are bytes everywhere.** Captures store base64 and the search works on bytes, because the bugs this tool finds are byte-level ones.
- **Cheapest explanation first.** The search tries the input as given, then one change, then two together, so the simplest cause that fits is the one reported. Bodies over 1 MB get one change only, to keep it fast.
- **Schemes are data.** A scheme is a header name, a template, an algorithm and an encoding in `src/core/schemes.ts`, so adding a sender is mostly one entry plus tests.
- **Secrets are never printed.** Output names a secret by where it came from, such as the option that supplied it.
- **A debugging tool, not a verifier.** It reports what changed; accepting requests in production is left to the provider's own library.

## Run it locally

You need Node 22 or later, and git. Nothing else. Python 3 is needed only for three of the tests. The tool is not on npm, so it runs from its repository.

1. Get the code.

   ```bash
   git clone https://github.com/ragnar-lothbrok/hookwhy.git
   cd hookwhy
   ```

   You should see: A new folder named `hookwhy`.

2. Install and build.

   ```bash
   npm install
   ```

   You should see: It ends with `found 0 vulnerabilities`. The tool is now built in `dist/`.

3. Put the command on your path.

   ```bash
   npm link
   hookwhy --version
   ```

   You should see: It prints `0.1.0`.

4. Check a signature that is right. The secret and signature here are the example from GitHub's docs.

   ```bash
   printf 'Hello, World!' > body.txt
   hookwhy verify --body-file body.txt --secret "It's a Secret to Everybody" \
     -H "X-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
   ```

   You should see: `GitHub: MATCH. The signature is right for this secret and body.`

5. Break it. `echo` adds a newline to the body, so the same signature no longer fits.

   ```bash
   echo 'Hello, World!' > body.txt
   hookwhy verify --body-file body.txt --secret "It's a Secret to Everybody" \
     -H "X-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
   ```

   You should see: `GitHub: NO MATCH as given.` and then `Reproduced with: the trailing newline removed`.

6. Open the web page from your own machine.

   ```bash
   npm run serve
   ```

   You should see: `Page: http://127.0.0.1:4410/` and `Docs: http://127.0.0.1:4410/docs/`. Open the first address and press "Parsed JSON". Press Ctrl+C to stop.

7. Catch a request. Start the listener in one terminal.

   ```bash
   hookwhy listen --port 4400
   ```

   You should see: `Listening on http://127.0.0.1:4400`.

8. Send it a request from a second terminal.

   ```bash
   curl -X POST http://127.0.0.1:4400/hook -d '{"hello":"world"}'
   ```

   You should see: curl prints `captured`. The listener prints a line with `POST /hook  17 bytes` and saves the request in `.hookwhy/`. Press Ctrl+C in the first terminal to stop it.

**Run the tests**

```bash
npm test
```

It ends with `fail 0`. Up to six tests are shown as skipped, one for each of Flask, Django, FastAPI, Ruby, PHP and Go that is not installed; [CONTRIBUTING.md](CONTRIBUTING.md) says how to run those.

**Stop and clean up**

Nothing keeps running in the background. `listen` and `serve` stop with Ctrl+C. To remove the example files and the `hookwhy` command:

```bash
rm -r body.txt .hookwhy
npm unlink -g hookwhy
```

## What it does

- **Names the cause.** It covers changes to the body, the secret, the address, the way the signature is written and the timestamp. The full list is under [Causes it can find](#causes-it-can-find).
- **Shows the signed bytes.** You see the exact bytes that reproduce the signature, with invisible characters spelled out, and the first byte where your body differs.
- **Checks your own code.** Give it the signature your code calculated and it looks for the mistake in that calculation.
- **Prints working code** for Express, Fastify, Next.js, AWS Lambda, Hono, Flask, Django, FastAPI, Ruby on Rails or Rack, PHP and Go.
- **Gives you something to pass on.** On the page, "Take it with you" copies or saves a report without the secret, the body or the signatures, and saves the request as a file for `hookwhy verify --capture`.
- **Saves and replays real requests.** `listen` stores webhooks that arrive on 127.0.0.1 with their exact bytes, `list` shows them, and `replay` sends one to your local app again.
- **Tells two secrets apart.** After a secret is changed, give it the old and the new one and it says which one signed the request.
- **Compares two copies of a body.** `compare` lists every byte that differs between the sender's copy and yours, and names the known change that explains it. No secret needed.
- **Works in three ways:** a [web page](https://ragnar-lothbrok.github.io/hookwhy/), a command line tool, and a [JavaScript module](#use-it-from-code).

Reference pages for the command line, the file formats and the module are in [`docs/`](docs/). They are published next to the web page, at https://ragnar-lothbrok.github.io/hookwhy/docs/.

## For debugging, not for production

hookwhy is a debugging tool. To verify webhooks in your running app, use your provider's own library, or [hookproof](https://github.com/avzamelek/hookproof), an MIT library by another author that checks many providers with one API and returns an error code when it rejects a request. A changed body and a wrong secret both come back as an invalid signature there, which is the right answer for a verifier. hookwhy is for the next question: what changed?

## More ways to use it

The provider is worked out from the header name. Use `--scheme` to set it yourself. Prefer `--secret-env` or `--secret-file` for real secrets.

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

`replay` sends the same bytes and headers. It refuses any address that is not on your computer unless you add `--allow-remote`. Signatures with a timestamp are too old after five minutes, or five seconds for Paddle; `--resign` signs the request again with the current time. A signed message id is kept as it arrived.

`hookwhy list` shows what is saved, oldest first, with the sender each request seems to come from:

```
20261227T053814Z-31096e  2026-12-27T05:38:14.190Z  POST /hook  1 byte  GitHub
20261227T053814Z-dd6603  2026-12-27T05:38:14.204Z  POST /other  2 bytes  sender not recognised
```

The web page can load one of these files too: open "Load a request saved by hookwhy listen". It fills in the sender, the headers and the body. The file holds no secret, so you still type that.

### The secret was changed, and I have both

```bash
hookwhy verify --body-file body.txt --secret-env NEW_SECRET --other-secret-env OLD_SECRET \
  -H "X-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
```

```
GitHub: NO MATCH as given. Found what reproduces the signature:
  Signed with: other secret 1 (from --other-secret-env OLD_SECRET)

* Another secret signed this request
  Reproduced with: other secret 1 used as the key, not the main secret
```

The main secret is the one your code uses. The others are tried only when the main one explains nothing, so a request the main secret signed still reports a match. The secrets themselves are never printed.

### Check a request you can copy whole

Many tools show a request as a curl command or as raw HTTP. Save that text and give it to hookwhy in one piece. It finds the sender, the headers and the body in it:

```bash
hookwhy verify --request-file request.txt --secret-env MY_SECRET
```

The text is only read. A curl command is never run, and nothing in it is expanded. A body that curl would read from a file has to be given with `--body-file`. On the web page, open "Paste a whole request or curl command".

### See how two copies of a body differ

Some senders show the body they sent in a delivery log. Save it, and compare it with the body your code got:

```bash
hookwhy compare --sent-file sent.txt --received-file received.txt
```

```
Sender's copy: 13 bytes. Your copy: 14 bytes.
DIFFERENT in 1 place.

At byte 13 of the sender's copy, byte 13 of yours:
  sender: (nothing)
  yours:  \n

A known change explains all of it:

* Line endings or whitespace at the edges changed
  The sender's copy is your copy with: the trailing newline removed
```

Use `--capture latest` in place of `--received-file` to compare with a request saved by `listen`. When no known change turns one copy into the other, it says so and still lists the differences.

### Get code that works

```bash
hookwhy fix --scheme stripe --framework express
```

Frameworks: Express, Fastify, Next.js route handlers, AWS Lambda (Node), Hono, Flask, Django, FastAPI, Ruby on Rails or Rack, PHP (8 or later), Go (1.22 or later, `net/http`). The Ruby, PHP and Go code needs no package.

### Check a sender that signs the address, such as Twilio

Twilio signs the full address it called and the form fields, not the bytes of the body. Give the address with `--url`, exactly as it is set in Twilio, with its query string:

```bash
printf '%s' 'To=%2B15550100&From=%2B15550199&Body=Hello' > form.txt

hookwhy verify --body-file form.txt --secret example-twilio-token \
  --url "http://example.com/sms?a=1" \
  -H "X-Twilio-Signature: Pv9da7So7y2KWeHgy1DNNLWvlVA="
```

```
Twilio: NO MATCH as given. Found what reproduces the signature:

* The address is not the one that was signed
  Reproduced with: https instead of http: https://example.com/sms?a=1
```

That is the usual fault behind a proxy or a tunnel: your app sees http, another host or another port. hookwhy tries http and https, the host names in the request headers, the port, a slash at the end, the query string, and the usual ways of joining the form fields wrongly.

- **JSON requests:** Twilio puts a hash of the body in the address, as `bodySHA256`. hookwhy checks the signature and that hash, so a body that was parsed and written again is found too.
- **Shared keys:** when the `X-Twilio-Webhooks-Signature-Settings` header is there, hookwhy uses the algorithm it names and tells you to use the shared key's secret.
- **Saved requests:** with `--capture`, the address is worked out from the saved `X-Forwarded-Host`, `X-Forwarded-Proto` and `Host` headers, and the output says which one it used. `--url` overrides it.
- **The printed code** reads the public start of your address from `PUBLIC_ORIGIN`, such as `https://example.com`, because your app cannot always see it.

Another sender that signs the address in front of the body works with `--scheme generic --template "{url}{body}"`.

### Check a sender that signs with a private key, such as Discord

Discord, SendGrid, PayPal and the `v2a` entries of Standard Webhooks have no shared secret. The sender signs with a private key and gives you the public one. Give that public key where the secret goes:

```bash
hookwhy verify --scheme discord --secret-env DISCORD_PUBLIC_KEY --body-file body.json \
  -H "X-Signature-Ed25519: $SIGNATURE" -H "X-Signature-Timestamp: $TIMESTAMP"
```

| Sender | What to give as the secret |
| --- | --- |
| Discord | The application's public key, 64 hex digits. |
| SendGrid | The verification key from the event webhook's settings, or the same key as PEM. |
| Standard Webhooks `v2a` | The `whpk_` key, and the endpoint id with `--endpoint`. |
| PayPal | The certificate as PEM text, for example with `--secret-file cert.pem`, and the webhook id with `--endpoint`. hookwhy does not download it: take the address in the `Paypal-Cert-Url` header, and use it only if it is on paypal.com. hookwhy takes the key out of the certificate and does not check who issued it. |

hookwhy finds the same changes to the body, the timestamp and the message as for the other senders. Nobody but the sender can make these signatures, so `--computed` and `--resign` do not work for them.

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
| `--request-file FILE` | The whole request: a curl command, a raw HTTP request, or header lines. Use `-` for standard input. Add `--body-file` when the body is not in it. |
| `-H`, `--header "Name: value"` | A request header. Repeat it as needed. |
| `--signature TEXT` | The signature header value, in place of `--header`. Add `--scheme`, because there is no header name to go by. |
| `--timestamp TEXT` | The timestamp header value, in place of `--header`. For Stripe and Paddle, the timestamp your code used, if it is not the one in the signature header. |
| `--id TEXT` | The message id header value, in place of `--header`. Standard Webhooks and Svix sign the id with the body. |
| `--url URL` | The full address the sender called, with its query string. Needed for Twilio, Square and HubSpot, which sign it. Worked out from the saved headers when you use `--capture`. |
| `--endpoint ID` | The id of the webhook or endpoint at the sender. PayPal and Standard Webhooks `v2a` sign it but do not send it. |
| `--computed TEXT` | The signature your own code calculated. |
| `--scheme NAME` | `stripe`, `github`, `shopify`, `razorpay`, `slack`, `standardwebhooks`, `svix`, `paddle`, `twilio`, `square`, `hubspot`, `zoom`, `line`, `bitbucket`, `linear`, `notion`, `dropbox`, `meta`, `discord`, `sendgrid`, `standardwebhookskey`, `paypal` or `generic`. Found from the headers when left out, except for `generic`. |
| `--tolerance SECONDS` | Allowed age of the timestamp. The default is 300, except 5 for Paddle and no limit for generic, Zoom, Discord, SendGrid and PayPal, whose docs name none. The other schemes sign no timestamp. |
| `--now SECONDS` | Check as if this were the current time, in Unix seconds. Useful for old requests. |
| `--fix FRAMEWORK` | Also print working code. Takes the same names as `hookwhy fix --framework`. |
| `--full` | Print all signed bytes. Long bodies are cut at 600 bytes otherwise. |
| `--json` | Print the result as JSON. |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |

With `--json`, `status` is `valid`, `outside-tolerance`, `explained`, `unexplained` or `cannot-check`. The causes are in `explanation.causes`, and bytes are given as `{"base64": "..."}`. The secret is not printed.

### compare

| Option | Meaning |
| --- | --- |
| `--sent-file FILE` | The body as the sender has it. Use `-` for standard input. |
| `--received-file FILE` | The body as your code got it. |
| `--capture NAME` | A saved request to use as the received body, in place of `--received-file`: an id, a file, or `latest`. |
| `--full` | Print every difference and all of each one. Otherwise the first 20 are shown, each cut at 80 bytes. |
| `--json` | Print the result as JSON. |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |

### listen

| Option | Meaning |
| --- | --- |
| `--port N` | The default is 4400. `0` picks a free port. |
| `--dir DIR` | Where to save requests. The default is `.hookwhy`. |
| `--forward URL` | Also send each request to your app, with its exact bytes, and give the sender your app's answer. An address without a path gets the path that was called. |
| `--status CODE` | Answer with this HTTP status in place of 200, to see what the sender does when a delivery fails. |
| `--allow-remote` | Allow a `--forward` address that is not on this computer. |
| `--scheme NAME` | Also check each request as it arrives. Needs a secret. |
| `--tolerance SECONDS` | Allowed age of the timestamp for that check. |

### list

| Option | Meaning |
| --- | --- |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |
| `--json` | Print the list as JSON: `id`, `receivedAt`, `method`, `path`, `bytes` and `scheme` for each capture. |

### replay NAME

| Option | Meaning |
| --- | --- |
| `--to URL` | Where to send the request. Redirects are not followed. |
| `--resign` | Sign again with the current time. Needs a secret. |
| `--scheme NAME` | For `--resign`, when the headers do not show the provider. |
| `--url URL` | For `--resign` with a sender that signs the address: the address to sign, when it is not the one in `--to`. |
| `--allow-remote` | Allow an address that is not on this computer. |
| `--dir DIR` | Where the captures are. The default is `.hookwhy`. |

### fix

| Option | Meaning |
| --- | --- |
| `--scheme NAME` | The scheme to write code for. |
| `--framework NAME` | `express`, `fastify`, `next`, `lambda`, `hono`, `flask`, `django`, `fastapi`, `ruby`, `php` or `go`. |

### The secret

Give it in one of these ways to `verify`, `listen --scheme` and `replay --resign`.

| Option | Meaning |
| --- | --- |
| `--secret-env NAME` | Read it from an environment variable. |
| `--secret-file FILE` | Read it from a file, byte for byte, so a newline at the end counts. |
| `--secret TEXT` | Give it directly. It ends up in your shell history, so use it for tests only. |

`verify` also takes other secrets that may have signed the request, such as the one from before a change. Each option can be repeated.

| Option | Meaning |
| --- | --- |
| `--other-secret-env NAME` | Read another secret from an environment variable. |
| `--other-secret-file FILE` | Read another secret from a file, byte for byte. |
| `--other-secret TEXT` | Give another secret directly. For tests only, as with `--secret`. |

The output numbers them in this order: those given with `--other-secret`, then `--other-secret-env`, then `--other-secret-file`. It also says where each came from.

### Generic scheme

These apply wherever `--scheme generic` is used.

| Option | Meaning | Default |
| --- | --- | --- |
| `--algorithm NAME` | `sha1`, `sha256`, `sha384` or `sha512` | `sha256` |
| `--encoding NAME` | `hex` or `base64` | `hex` |
| `--prefix TEXT` | Text in front of the digest, such as `sha256=` | none |
| `--template TEXT` | What is signed. Must contain `{body}` once, and may contain `{timestamp}`, `{id}` and `{url}`. | `{body}` |
| `--signature-header NAME` | The header that carries the signature | `X-Signature` |
| `--timestamp-header NAME` | The header that carries the timestamp | none |
| `--id-header NAME` | The header that carries the message id, for a template with `{id}` | none |

`--help` and `--version` work on their own.

## Exit codes

| Code | `verify` | `compare` | `replay` |
| --- | --- | --- | --- |
| 0 | The signature matches | The two copies are the same | The server answered with a 2xx status |
| 1 | It does not match, or the timestamp is outside the allowed window | The copies differ | The server gave another status |
| 2 | Wrong usage, or a file that cannot be read | Wrong usage, or a file that cannot be read | Wrong usage, a refused address, or no connection |
| 3 | Cannot check: the signature is missing or cannot be read, or the address is missing | not used | not used |

`verify` exits with 1 when one of the other secrets signed the request, because the main secret did not. `list` and `fix` exit with 0, or 2 for wrong usage.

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

`explain` takes the same inputs as `verify`: `scheme`, `secret`, `otherSecrets`, `body`, `headers`, `signature`, `timestamp`, `id`, `url`, `computed`, `now`, `toleranceSeconds`, and `generic` with the settings above. `compare(sent, received)` is the body comparison; it takes two `Uint8Array` values and needs no secret. `snippet`, `sign`, `detectScheme`, `resolveScheme`, `schemeFor` and `guessUrl` are exported as well. This is version 0.1, so names may still change. Use it in tests and debugging tools, not to accept requests in production.

## Supported schemes

| Scheme | Header | What is signed | Written as | Docs |
| --- | --- | --- | --- | --- |
| Stripe | `Stripe-Signature` | `{timestamp}.{body}` | hex, after `v1=` | [Stripe](https://docs.stripe.com/webhooks#verify-manually) |
| GitHub | `X-Hub-Signature-256` | `{body}` | hex, after `sha256=` | [GitHub](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) |
| Shopify | `X-Shopify-Hmac-Sha256` or `Shopify-Hmac-Sha256` | `{body}` | base64 | [Webhooks](https://shopify.dev/docs/apps/build/webhooks/verify-deliveries), [Events](https://shopify.dev/docs/apps/build/events/verify-deliveries) |
| Razorpay | `X-Razorpay-Signature` | `{body}` | hex | [Razorpay](https://razorpay.com/docs/webhooks/validate-test/) |
| Slack | `X-Slack-Signature` | `v0:{timestamp}:{body}` | hex, after `v0=` | [Slack](https://docs.slack.dev/authentication/verifying-requests-from-slack) |
| Standard Webhooks | `Webhook-Signature`, with `Webhook-Id` and `Webhook-Timestamp` | `{id}.{timestamp}.{body}` | base64, after `v1,` | [Specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md), [GitLab](https://docs.gitlab.com/user/project/integrations/webhooks/) |
| Svix | `Svix-Signature`, with `Svix-Id` and `Svix-Timestamp` | `{id}.{timestamp}.{body}` | base64, after `v1,` | [Svix](https://docs.svix.com/receiving/verifying-payloads/how-manual) |
| Paddle | `Paddle-Signature` | `{timestamp}:{body}` | hex, after `h1=` | [Paddle](https://developer.paddle.com/webhooks/signature-verification) |
| Twilio | `X-Twilio-Signature` | `{url}{params}` | base64 | [Twilio](https://www.twilio.com/docs/usage/webhooks/webhooks-security) |
| HubSpot | `X-HubSpot-Signature-v3`, with `X-HubSpot-Request-Timestamp` | `POST{url}{body}{timestamp}` | base64 | [HubSpot](https://developers.hubspot.com/docs/api/webhooks/validating-requests) |
| Square | `X-Square-HmacSha256-Signature` | `{url}{body}` | base64 | [Square](https://developer.squareup.com/docs/webhooks/step3validate) |
| Zoom | `X-Zm-Signature`, with `X-Zm-Request-Timestamp` | `v0:{timestamp}:{body}` | hex, after `v0=` | [Zoom](https://developers.zoom.us/docs/api/webhooks/) |
| Meta and WhatsApp | `X-Hub-Signature-256` | `{body}` | hex, after `sha256=` | [Meta and WhatsApp](https://developers.facebook.com/docs/graph-api/webhooks/getting-started) |
| LINE | `X-Line-Signature` | `{body}` | base64 | [LINE](https://developers.line.biz/en/docs/messaging-api/verify-webhook-signature/) |
| Bitbucket | `X-Hub-Signature` | `{body}` | hex, after `sha256=` | [Bitbucket](https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/) |
| Linear | `Linear-Signature` | `{body}` | hex | [Linear](https://linear.app/developers/webhooks) |
| Notion | `X-Notion-Signature` | `{body}` | hex, after `sha256=` | [Notion](https://developers.notion.com/reference/webhooks) |
| Dropbox | `X-Dropbox-Signature` | `{body}` | hex | [Dropbox](https://docs.dropboxapi.com/dropbox-api/docs/webhooks) |
| Discord | `X-Signature-Ed25519`, with `X-Signature-Timestamp` | `{timestamp}{body}` | hex, Ed25519 | [Discord](https://docs.discord.com/developers/interactions/overview) |
| SendGrid | `X-Twilio-Email-Event-Webhook-Signature`, with `X-Twilio-Email-Event-Webhook-Timestamp` | `{timestamp}{body}` | base64, ECDSA P-256 | [SendGrid](https://github.com/sendgrid/sendgrid-nodejs/tree/main/packages/eventwebhook) |
| Standard Webhooks with a public key | `Webhook-Signature`, with `Webhook-Id` and `Webhook-Timestamp` | `{endpoint}.{id}.{timestamp}.{body}` | base64, after `v2a,`, Ed25519 | [Standard Webhooks with a public key](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) |
| PayPal | `Paypal-Transmission-Sig`, with `Paypal-Transmission-Id` and `Paypal-Transmission-Time` | `{id}\|{timestamp}\|{endpoint}\|{crc32}` | base64, RSA | [PayPal](https://developer.paypal.com/api/rest/webhooks/rest/) |
| Generic | you choose | you choose | hex or base64 | HMAC with SHA-1, 256, 384 or 512 |

The senders with a shared secret use HMAC-SHA256, except Twilio, which uses HMAC-SHA1 unless a shared key is set to SHA-256.

For Twilio, `{url}` is the full address and `{params}` the form fields: sorted by name, each name followed by its value, with nothing in between. For a JSON body, `{params}` is empty and the address carries the hash of the body.

Square and HubSpot sign the full address and then the raw body, so they need `--url` too. HubSpot also signs the request method, which is always POST for webhooks, and its time is in milliseconds. This is version 3 of its signature; the older ones are not checked.

Meta uses the same header and rule as GitHub, so either choice gives the same answer. hookwhy picks Meta when the saved request has Meta's user agent.

Standard Webhooks and Svix do not use the text of the secret as the key. The key is the secret with `whsec_` removed and the rest decoded from base64. Their header can hold several entries separated by spaces; hookwhy checks every `v1` entry. Use `standardwebhooks` for any sender that follows that specification, including a GitLab webhook that has a signing token.

## Causes it can find

- **Body:** JSON parsed and written again (spacing, indentation, escapes, sorted keys), newlines added, lost or converted, character set changes, a byte order mark, base64 or double-encoded bodies, form fields encoded again, an empty body, `[object Object]`.
- **Secret:** extra or missing whitespace, quotes, a variable name left in front, the `whsec_` prefix added or removed, decoding that should not happen, a base64 secret used as text where the decoded bytes are the key, an empty or `undefined` secret, and another secret that you also gave, such as the one from before a change.
- **Address:** http and https mixed up, another host from the request headers, a port added or removed, a slash at the end, a lost query string, a missing `bodySHA256`. For Twilio also form fields that are not sorted, repeated, trimmed or left out.
- **Signature:** hex and base64 mixed up, upper-case hex, a missing or extra prefix, the old GitHub SHA-1 header, Stripe's `v0` value, another hash algorithm.
- **Timestamp and message:** expired or in the future, milliseconds, your own clock (up to five minutes off), a time taken from the body, a missing timestamp or separator, a message id left out.

It looks for one cause first, then two together. How the signature is written and an expired timestamp are found on top of those.

## Limits

- It cannot tell a wrong secret from a body that was changed in an unknown way. Both look the same from outside, so it lists both.
- Some changes cannot be undone: reordered keys (unless the sender sorted them), `1.0` turned into `1`, or missing data.
- A reproduced cause tells you which change explains the signature. It does not tell you which line or proxy made that change.
- When two changes give the same bytes, it shows one and lists the other.
- For bodies over 1 MB it looks for one cause only.
- For senders that sign with a private key it cannot say what the signature should have been, only whether a message fits it. The older `v1a` entries of Standard Webhooks are not checked.
- For Twilio it cannot guess a different path, or a host name that is not in the request headers. Twilio signs the address of a JSON request and not the body, so without `bodySHA256` in the address nothing shows whether the body was changed; hookwhy says so.
- GitLab's older secret token (`X-Gitlab-Token`) is a plain value, not a signature, so there is nothing to explain. hookwhy says so when it sees one.
- `compare` lines the two copies up byte by byte. When they differ in more than 1,000 bytes (100 for copies over 200 KB together), it shows the whole stretch that differs as one block. It names a known change only when that change gives exactly the other copy.
- Stripe may add `secret` and `payload` entries to its header. They are not signed, so hookwhy uses them as hints only.
- Pasting a body into the web page turns CRLF into LF. Use a file or base64 when exact bytes matter.

## What is real and what is a stand-in

- hookwhy does not talk to any provider. It has no accounts, keys or network calls of its own.
- The signature rules come from each provider's public docs, linked in the table above. The tests use the examples those docs publish, where they exist.
- Stripe, Shopify and Paddle publish no complete example with a secret, so their tests use signatures made locally in the way their docs describe. Svix is tested with the example in its docs, and Standard Webhooks with the example in the tests of its JavaScript library. Twilio is tested with the examples in the tests of its Node library, and Square, LINE and Bitbucket with the examples in their docs. SendGrid is tested with the example in the tests of its Node library, and the `v2a` entries of Standard Webhooks with the example in the specification. Discord and PayPal are tested with keys made for each test run. HubSpot, Zoom, Meta, Linear, Notion and Dropbox are tested with signatures made locally by the rule in their docs. Nothing has been checked against live deliveries from any provider, GitLab included.
- `replay --resign` and the examples on the web page sign requests locally with the secret you give. That is the same calculation the provider does, but it is not the provider signing.
- The printed framework code is run inside the real frameworks in the tests. It is a starting point for your handler, not a maintained library.

## Configuration

There is no configuration file and no environment variable that hookwhy reads on its own. Everything is an option on the command line; `--secret-env` names the variable to read the secret from. Captures go to `.hookwhy/` in the current folder unless you pass `--dir`.

## Privacy

The web page is one HTML file with its script and style inside. Its content security policy allows only that script and blocks requests made by code. The secret is not stored or put in the address, and the fields are cleared when you leave. A capture file you load is read in the page and handled the same way. You can save the page and use it offline. GitHub Pages hosts it, so GitHub sees the page visit itself.

On the command line, prefer `--secret-env` or `--secret-file`. A secret passed with `--secret` ends up in your shell history.

## Decisions made for the owner to confirm

These were chosen while building, each the cautious option. Any of them is easy to change.

| Decision | What was chosen | Other options |
| --- | --- | --- |
| Which senders to add | Standard Webhooks (which also covers GitLab signing tokens), Svix, Paddle and Twilio first, then Square, HubSpot, Zoom, Meta, LINE, Bitbucket, Linear, Notion and Dropbox. Each one has a rule on a public page of the sender. | Leave any of them out. |
| Senders that sign with a private key | The public key goes where the secret goes, in `--secret-env` and the other options, and in the same box of the page. The scheme id for the `v2a` entries is `standardwebhookskey`. | Separate options such as `--public-key`. |
| The certificate of PayPal | You download it and give it to hookwhy, which makes no requests of its own. | Download it, after checking that the address is on paypal.com. |
| The address of a saved Twilio request | Worked out from the saved headers, taking https when they do not say, and the output names the address it used. | Always ask for `--url`. |
| The address for `replay --resign` with Twilio | The one in `--to`, because that is what your local app sees. `--url` changes it. | Keep the original address. |
| Paddle's time window | 5 seconds, the limit Paddle's own libraries use. An older saved request reports "match, but too old" unless you pass `--tolerance` or `--now`. | 300 seconds, like the other senders. |
| Names | Commands `compare` and `list`. Options `--sent-file`, `--received-file`, `--other-secret`, `--other-secret-env`, `--other-secret-file`, `--id`, `--id-header`, `--url`. Scheme ids `standardwebhooks`, `svix`, `paddle`, `twilio`, `square`, `hubspot`, `zoom`, `line`, `bitbucket`, `linear`, `notion`, `dropbox`, `meta`. | Any other names; they are in one place, `src/cli/main.ts` and `src/core/schemes.ts`. |
| Result when another secret signed the request | "NO MATCH as given" with the cause "Another secret signed this request", exit code 1, because the main secret is the one your code uses. | A match with exit code 0. |
| When the other secrets are tried | Only after the main secret explains nothing. | Always, reporting every secret that fits. |
| Exit codes of `compare` | 0 for the same, 1 for different, like `diff`. | Always 0. |
| Whitespace around a Standard Webhooks or Svix secret | Ignored, as their libraries do. A secret that is not base64 is used as text, with a note saying so. | Treat the whitespace as a cause. |
| Loading a capture in the web page | The file is read in the page, fills in everything except the secret, and is not kept. | Leave captures to the command line only. |
| How far `compare` lines copies up | Up to 1,000 differing bytes, then one block. | A higher limit, at the cost of speed on large bodies. |
| `replay --resign` and message ids | The id that arrived is kept, as a sender does when it tries again. | A new id for each replay. |

## Development

```bash
npm install
npm test
```

The tests use the published examples from GitHub's and Slack's docs, Razorpay's Node library and the HMAC RFCs. Stripe and Shopify do not publish a full example with a secret, so those are tested with signatures made separately with `node:crypto`. Every scheme is run against the body, secret and coding mistakes above. The printed code is run for every framework.

The Ruby, PHP and Go tests need Ruby 3.1, PHP 8 and Go 1.22 or later. The three Python framework tests need Flask, Django and FastAPI. Each is skipped when its language or package is not installed, and the summary shows it as skipped. To run the Python ones too:

```bash
python3 -m venv .venv
.venv/bin/pip install flask django fastapi httpx cryptography
npm test
```

GitHub Actions has all of them and runs everything on Node 22 and 24 for each push, with no test skipped. The Ruby code is called as a Rack app, which is also how Rails calls it; no test starts Rails itself.

`npm test` builds the tool and the page, then runs every test. `npm run serve` builds the page and docs and serves them on 127.0.0.1. To run one file: `npm run build && npm run build:web && node --test test/causes.test.mjs`.

### Project layout

| Path | What is in it |
| --- | --- |
| `src/core/` | The search: schemes, the changes it tries, the report, the body comparison, the framework code. No runtime dependencies. |
| `src/cli/` | The command line tool: options, the local listener, capture files, the list, replay. |
| `web/` | Source of the web page. `npm run build:web` turns it into one file, `site/index.html`. |
| `docs/` | The reference pages. Plain HTML and CSS, copied to `site/docs/` by the build. `docs/diagrams/` has the draw.io files. |
| `scripts/` | `build-web.mjs` builds `site/`. `serve-site.mjs` serves it on 127.0.0.1 for `npm run serve`. `draw-diagrams.mjs` writes the diagrams. |
| `test/` | Tests, run with Node's own test runner. |
| `.github/workflows/ci.yml` | Runs the tests on each push, then publishes `site/` to GitHub Pages. |

To add a scheme, start with `src/core/schemes.ts`. [CONTRIBUTING.md](CONTRIBUTING.md) has the steps and the rules for changes.

## Licence

[MIT](LICENSE). hookwhy is not affiliated with any of the providers named here.
