# Contributing to hookwhy

Thanks for looking. hookwhy is open source under the [MIT licence](LICENSE), and changes from outside are welcome. By sending a change you agree that it is released under the same licence.

## What you need

- Node 22 or later
- git
- Python 3, Ruby 3.1, PHP 8 and Go 1.22 or later, only if you want to run the tests of the printed code in those languages
- `openssl`, which the tests use to make a certificate

## Set up

```bash
git clone https://github.com/ragnar-lothbrok/hookwhy.git
cd hookwhy
npm install
npm test
```

`npm install` also builds the tool into `dist/`.

## Run the tests

| Command | What it does |
| --- | --- |
| `npm test` | Builds the tool and the page, then runs every test. |
| `npm run build` | Compiles and type checks `src/`. |
| `npm run build:web` | Type checks the page and writes `site/`. |
| `npm run serve` | Builds the page and docs and serves them at `http://127.0.0.1:4410/`. |
| `node --test test/causes.test.mjs` | Runs one test file. Build first. |

The test files:

| File | What it covers |
| --- | --- |
| `test/vectors.test.mjs` | Published examples from provider docs and the HMAC RFCs. |
| `test/causes.test.mjs` | Every cause, for every scheme, with signatures made separately with `node:crypto`. |
| `test/units.test.mjs` | The small parts on their own: bytes, hashes, JSON rewriting, addresses, templates, printed answers, the limits of `listen`. |
| `test/senders.test.mjs` | Finding the sender, the examples senders publish, and schemes that sign the address and the body. |
| `test/publickey.test.mjs` | Senders that sign with a private key: Discord, SendGrid, PayPal and Standard Webhooks `v2a`. Needs `openssl`. |
| `test/summary.test.mjs` | The report to pass on, and that it holds no secret, body or signature. |
| `test/request.test.mjs` | Reading curl commands and raw HTTP requests. |
| `test/pages.test.mjs`, `test/seal.test.mjs` | Titles and descriptions, the theme and its contrast, and the seal drawing. |
| `test/twilio.test.mjs` | Twilio: the address, the form fields, JSON bodies, shared keys, and the command line for them. |
| `test/cli.test.mjs` | The command line: exit codes, `listen`, `replay`, the loopback rule. |
| `test/features.test.mjs` | Which of several secrets signed a request, senders that sign a message id, and the body comparison. |
| `test/cli-features.test.mjs` | The command line for those: `compare`, `list`, `--other-secret`, `--id`. |
| `test/snippets.test.mjs` | The printed framework code, run inside each framework. |
| `test/web.test.mjs` | The built page: its security policy, and that it loads and stores nothing. |
| `test/readme.test.mjs` | The README: every option is listed, and its examples give the answers it says. |
| `test/docs.test.mjs` | The reference pages in `docs/`: they match the options, formats, causes and exports in the code. Also that the diagrams match the script that draws them. |

The tests for Ruby, PHP and Go are skipped when the language is missing, and the three Python framework tests when the packages are. To run the Python ones:

```bash
python3 -m venv .venv
.venv/bin/pip install flask django fastapi httpx cryptography
npm test
```

There is no linter. `tsc` runs in strict mode and must pass.

## Code layout

- `src/core/` is the search. It has no runtime dependencies and uses only Web Crypto, because the same code runs in the browser page.
- `src/cli/` is the command line tool. Node-only code goes here.
- `web/` is the page. It is built into one HTML file whose security policy allows only its own script and style.
- `docs/theme.css` holds every colour, type and spacing value, for the page and the docs. Light and dark are in the same line. `web/seal.ts` draws the seal and `web/loupe.ts` the byte comparison.
- `web/preview.png` is the picture shown when a link is shared. It is 1200 by 630 and shows made-up data only, as do the pictures in `docs/screenshots/`.
- `docs/` holds the reference pages: plain HTML and CSS, no scripts.

## Rules the code follows

- **Never name a cause that was not reproduced.** A cause is reported only when the changed input gives an HMAC equal to the signature. Hints go in `notes` and are worded as hints.
- **Bytes stay bytes.** Bodies are `Uint8Array` from start to end. Do not pass a body through a string unless that is the change being tried.
- **No runtime dependencies**, and no network calls from the core or the page.
- **The page makes no requests and stores nothing.** No outside scripts, fonts or images, no `localStorage`, nothing in the address.
- **`listen` binds to 127.0.0.1 only, and `replay` refuses non-local addresses without `--allow-remote`.** Do not add a way around either.
- **Plain wording.** Messages say what happened and what to do, in short sentences. Scheme rules link to the provider's own docs.
- TypeScript in strict mode, ES modules, two-space indentation, double quotes.
- Tests use `node:test`. Their names are sentences that say what is promised.

### Adding a scheme

1. Add it to `src/core/schemes.ts` with a link to the provider's documentation of the scheme.
2. Add its secret to `test/helpers.mjs` and its header layout to `headersFor` there. The cause tests then run for it. Add its variable name to `ENV` in `src/core/snippets.ts` and in `test/snippets.test.mjs`, so the printed code is run for it too.
3. If the provider publishes an example with a secret, body and signature, add it to `test/vectors.test.mjs`.
4. Add it to the tables in `README.md` and `docs/index.html`.

### Changing a diagram

The files in `docs/diagrams/` are written by `scripts/draw-diagrams.mjs`, the `.drawio` file and the `.svg` picture from one definition. Change the definition and run `node scripts/draw-diagrams.mjs`. A test fails when a file was edited by hand. To try out a layout, open the `.drawio` file at app.diagrams.net and carry the numbers over.

### Adding a cause

1. Add the change in `src/core/variants.ts` and its wording in `src/core/advice.ts`.
2. Add a test in `test/causes.test.mjs` that signs separately with `node:crypto` and checks that exactly this cause is named.
3. Add it to the list in `README.md`, and to `docs/formats.html` if it has a new id.

## Commits

One change per commit. The subject is a short plain sentence that says what the change does, for example "Reach localhost without a name lookup". No prefixes or tags.

## Proposing a change

1. For anything larger than a small fix, open an issue first and say what you want to change and why.
2. Fork the repository and make a branch from `main`.
3. Make the change with tests. Update the README and `docs/` if behaviour, options or output change; two tests fail if they drift.
4. Run `npm test` and make sure everything passes.
5. Open a pull request that says what changed and how you checked it.

A reviewer checks that:

- the tests pass in GitHub Actions on Node 22 and 24;
- new behaviour has a test that would fail without the change;
- the rules above still hold;
- the README and `docs/` match the code;
- the wording is plain.

## Sample data

Use invented data only, in code, tests, docs, issues and pull requests.

- Never include a real secret, key or token, even an expired one. Use values that are obviously made up, such as `whsec_example_not_a_real_secret`.
- Never include real webhook payloads or anything with personal data. Write a small payload by hand.
- Never commit `.env` files or the `.hookwhy/` folder. Captured requests can hold personal data.

If you paste a failing request into an issue, replace the secret and any personal data first, then sign it again so the example still shows the problem.

## Security problems

If you find a way to make `listen` reachable from another machine, to make `replay` send to a non-local address without the flag, or to make the page send data, please report it privately through the repository's "Report a vulnerability" button on GitHub, not in a public issue.
