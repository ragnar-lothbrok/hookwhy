import { type Bytes, decodeUtf8, fromBase64, toBase64, utf8, visible } from "../src/core/bytes.js";
import { compare } from "../src/core/compare.js";
import { type Explanation, explain, type Report, type VerifyInput } from "../src/core/explain.js";
import { guessUrl } from "../src/core/address.js";
import { detectScheme, SCHEMES, type SchemeId } from "../src/core/schemes.js";
import { parseRequest } from "../src/core/request.js";
import { sign } from "../src/core/sign.js";
import { reportText } from "../src/core/summary.js";
import { type Framework, FRAMEWORKS, snippet } from "../src/core/snippets.js";
import type { Algorithm } from "../src/core/hmac.js";
import { button, el } from "./dom.js";
import { loupe } from "./loupe.js";
import { digestIn, seal, type SealState } from "./seal.js";

const $ = <T extends HTMLElement = HTMLInputElement>(id: string): T => document.getElementById(id) as T;
const secret = $<HTMLTextAreaElement>("secret");
const signature = $<HTMLTextAreaElement>("signature");
const timestamp = $("timestamp");
const messageId = $("message-id");
const address = $("url");
const endpoint = $("endpoint");
const otherSecret = $<HTMLTextAreaElement>("other-secret");
const capture = $("capture");
const sent = $<HTMLTextAreaElement>("sent");
const received = $<HTMLTextAreaElement>("received");
const sentFile = $("sent-file");
const receivedFile = $("received-file");
const body = $<HTMLTextAreaElement>("body");
const kind = $<HTMLSelectElement>("body-kind");
const file = $("file");
const computed = $<HTMLTextAreaElement>("computed");
const result = $<HTMLElement>("result");
const go = $<HTMLButtonElement>("go");
const stale = $<HTMLElement>("stale");

let framework: Framework = "express";
const FIRST: SchemeId[] = ["stripe", "github", "shopify", "razorpay", "slack", "standardwebhooks", "svix", "paddle", "twilio", "generic"];

for (const scheme of Object.values(SCHEMES)) {
  const input = el("input") as HTMLInputElement;
  input.type = "radio";
  input.name = "scheme";
  input.value = scheme.id;
  input.checked = scheme.id === "stripe";
  input.addEventListener("change", update);
  const label = el("label", {}, input, el("span", { text: scheme.name }));
  // The most used senders are in view. The rest wait behind a button.
  if (!FIRST.includes(scheme.id)) label.dataset.more = "";
  $<HTMLElement>("schemes").append(label);
}
const more = button("", "plain", () => showMore(more.getAttribute("aria-expanded") !== "true"));
more.setAttribute("aria-controls", "schemes");
$<HTMLElement>("schemes").after(more);

/** Shows or hides the less used senders. The chosen one is always in view. */
function showMore(open: boolean): void {
  const extra = document.querySelectorAll<HTMLElement>("#schemes [data-more]");
  for (const label of extra) label.hidden = !open && !label.querySelector("input")!.checked;
  more.setAttribute("aria-expanded", String(open));
  more.textContent = open ? "Show fewer senders" : `Show ${extra.length} more senders`;
}
showMore(false);

const chosen = () => document.querySelector<HTMLInputElement>("input[name=scheme]:checked")!.value as SchemeId;

function update(): void {
  const scheme = SCHEMES[chosen()];
  const generic = scheme.id === "generic";
  showMore(more.getAttribute("aria-expanded") === "true");
  $<HTMLElement>("generic").hidden = !generic;
  const timed = generic ? $("template").value.includes("{timestamp}") : scheme.timestampHeader !== undefined;
  $<HTMLElement>("timestamp-field").hidden = !timed;
  $<HTMLElement>("timestamp-label").textContent = generic ? "Timestamp" : `${title(scheme.timestampHeader ?? "timestamp")} header`;
  $<HTMLElement>("id-field").hidden = generic ? !$("template").value.includes("{id}") : scheme.idHeader === undefined;
  $<HTMLElement>("url-field").hidden = !(generic ? $("template").value : scheme.template).includes("{url}");
  $<HTMLElement>("endpoint-field").hidden = !scheme.endpointName;
  $<HTMLElement>("endpoint-label").textContent = scheme.endpointName ?? "";
  // A public key is no secret, so it can be seen. Nobody but the sender can calculate its signatures.
  $<HTMLElement>("secret-label").textContent = scheme.id === "paypal" ? "Certificate" : scheme.publicKey ? "Public key" : "Secret";
  $<HTMLElement>("reveal").hidden = scheme.publicKey !== undefined;
  secret.classList.toggle("masked", !scheme.publicKey);
  secret.rows = scheme.publicKey === "rsa" ? 4 : scheme.publicKey ? 2 : 1;
  $<HTMLElement>("computed-part").hidden = scheme.publicKey !== undefined;
  $<HTMLElement>("id-label").textContent = generic ? "Message id" : `${title(scheme.idHeader ?? "id")} header`;
  $<HTMLElement>("signature-label").textContent = generic ? "Signature" : `${title(scheme.signatureHeader)} header`;
  $<HTMLElement>("secret-help").textContent = `Use ${scheme.secretName}.`;
  body.hidden = kind.value === "file";
  file.hidden = kind.value !== "file";
  $<HTMLElement>("body-help").textContent =
    kind.value === "text"
      ? "A text box turns Windows line endings into plain newlines. Use a file or base64 if exact bytes matter."
      : kind.value === "base64"
        ? "The exact bytes, encoded as base64."
        : "Read on this device only.";
}

const title = (header: string) => header.replace(/(^|-)([a-z])/g, (_, dash: string, c: string) => dash + c.toUpperCase());

async function readBody(): Promise<Bytes> {
  if (kind.value === "file") {
    const picked = file.files?.[0];
    if (!picked) throw new Error("Choose the body file first.");
    return new Uint8Array(await picked.arrayBuffer());
  }
  if (kind.value === "base64") {
    const text = body.value.replace(/\s+/g, "");
    const bytes = text ? fromBase64(text) : new Uint8Array();
    if (!bytes) throw new Error("The body is not valid base64.");
    return bytes;
  }
  return utf8(body.value);
}

async function run(move = true): Promise<void> {
  go.disabled = true;
  go.textContent = "Inspecting the seal";
  result.setAttribute("aria-busy", "true");
  try {
    const bytes = await readBody();
    const id = chosen();
    const input: VerifyInput = {
      scheme: id,
      secret: secret.value,
      body: bytes,
      signature: signature.value,
      timestamp: $<HTMLElement>("timestamp-field").hidden ? undefined : timestamp.value,
      id: $<HTMLElement>("id-field").hidden ? undefined : messageId.value,
      url: $<HTMLElement>("url-field").hidden ? undefined : address.value,
      endpoint: $<HTMLElement>("endpoint-field").hidden ? undefined : endpoint.value,
      otherSecrets: otherSecret.value ? [otherSecret.value] : [],
      computed: $<HTMLElement>("computed-part").hidden ? undefined : computed.value,
      generic: {
        algorithm: $<HTMLSelectElement>("algorithm").value as Algorithm,
        encoding: $<HTMLSelectElement>("encoding").value as "hex" | "base64",
        prefix: $("prefix").value,
        template: $("template").value,
      },
    };
    const report = await explain(input);
    show(report, bytes);
    result.append(keep(report, input, bytes));
  } catch (error) {
    result.replaceChildren(sealed("none", "", "Cannot check yet", (error as Error).message));
  } finally {
    go.disabled = false;
    go.textContent = "Find the cause";
    result.removeAttribute("aria-busy");
  }
  stale.hidden = true;
  $<HTMLElement>("status").textContent = [...result.querySelectorAll(".verdict h2, .cause h3")].map((h) => h.textContent).join(". ");
  if (move && matchMedia("(max-width: 900px)").matches) result.scrollIntoView({ block: "start" });
}

/** Ways to take the result along. Nothing is stored or sent: the text goes to the clipboard, or to a file the reader saves. */
function keep(report: Report, input: VerifyInput, bytes: Bytes): HTMLElement {
  const text = reportText(report, [input.secret, ...(input.otherSecrets ?? []), input.url]);
  const said = el("p", { class: "help" });
  said.setAttribute("role", "status");
  const note = "The report leaves out the secret, the body and the signatures. The request file holds the body and headers, for hookwhy verify --capture and replay, but not the secret.";
  said.textContent = note;
  const copy = button("Copy the report", "plain", () => {
    navigator.clipboard.writeText(text).then(
      () => (said.textContent = `Copied. ${note}`),
      () => (said.textContent = `The browser did not allow copying. Save the report instead. ${note}`),
    );
  });
  const save = button("Save the report", "plain", () => download("hookwhy-report.txt", text, "text/plain"));
  const request = button("Save the request", "plain", () => download("hookwhy-request.json", JSON.stringify(asCapture(report, input, bytes), null, 2), "application/json"));
  return el("div", { class: "keep" }, el("h3", { text: "Take it with you" }), el("div", { class: "steps" }, copy, save, request), said);
}

/** The same file that "hookwhy listen" writes, with the headers that the form knows. */
function asCapture(report: Report, input: VerifyInput, bytes: Bytes) {
  const { signatureHeader, timestampHeader, idHeader } = report.scheme;
  const headers: [string, string][] = [[title(signatureHeader), input.signature ?? ""]];
  if (timestampHeader && input.timestamp) headers.push([title(timestampHeader), input.timestamp]);
  if (idHeader && input.id) headers.push([title(idHeader), input.id]);
  let path = "/";
  try {
    const url = new URL(input.url ?? "");
    path = url.pathname + url.search;
    headers.push(["Host", url.host], ["X-Forwarded-Proto", url.protocol.slice(0, -1)]);
  } catch {
    // Most senders do not sign the address, so the form has none.
  }
  return { version: 1, id: "from-the-page", receivedAt: new Date().toISOString(), method: "POST", path, headers, bodyBase64: toBase64(bytes) };
}

function download(name: string, text: string, type: string): void {
  const link = el("a") as HTMLAnchorElement;
  link.href = URL.createObjectURL(new Blob([text], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

const LABEL: Record<SealState, string> = {
  whole: "An unbroken wax seal. The marks of the two signatures mirror each other.",
  aged: "An unbroken wax seal with fine cracks: the signatures are equal, but the time is not accepted.",
  broken: "A wax seal broken in two. The marks of the two signatures differ.",
  lost: "A broken wax seal with a piece missing. No known change makes the signatures equal.",
  none: "An empty place for a seal. There is no signature to read.",
};

/** The verdict with the seal beside it. A broken seal can be mended by applying the change that was found. */
function sealed(state: SealState, tone: string, heading: string, text: string, given?: string): HTMLElement {
  const sender = digestIn(signature.value);
  const yours = given === undefined ? undefined : digestIn(given);
  const picture = seal(state, LABEL[state], sender, yours);
  const words = el("div", {}, el("h2", { text: heading }), el("p", { text }));
  if (sender && yours) words.append(el("p", { class: "key", text: "Each mark is one byte. Outer ring: the signature that arrived. Inner ring: the signature your input gives." }));
  if (state === "broken") {
    const mend = button("Apply the change", "plain", () => {
      const mended = picture.classList.toggle("mended");
      mend.textContent = mended ? "Show it as given" : "Apply the change";
      mend.setAttribute("aria-pressed", String(mended));
      picture.setAttribute("aria-label", mended ? "The seal with the change applied: whole, and the marks mirror each other." : LABEL.broken);
    });
    mend.setAttribute("aria-pressed", "false");
    words.append(mend);
  }
  return el("div", { class: `verdict sealed ${tone}` }, picture as unknown as HTMLElement, words);
}

const verdict = (tone: string, heading: string, text: string) => el("div", { class: `verdict ${tone}` }, el("h2", { text: heading }), el("p", { text }));

function show(report: Report, bytes: Bytes): void {
  const out: Node[] = [];
  const count = report.explanation?.causes.length ?? 0;
  const own = report.computed;
  const right = report.status === "valid" || report.status === "outside-tolerance";
  const inCode = report.status === "valid" && own?.status === "explained";
  const given = report.expected?.signature;
  if (inCode) out.push(sealed("whole", "good", "The request is fine. The mistake is in your code.", "The sender's signature matches this secret and body. Your code's signature is reproduced with the change below.", given));
  else if (report.status === "valid") out.push(sealed("whole", "good", "The signature matches", report.scheme.publicKey ? "The public key and body belong to this signature." : "The secret and body are the ones the sender used.", given));
  else if (report.status === "outside-tolerance") out.push(sealed("aged", "bad", "The digest matches, but the time does not", "Code that checks the timestamp will reject this request.", given));
  else if (report.status === "explained") out.push(sealed("broken", "bad", count === 1 ? "Found the cause" : `Found ${count} causes together`, count === 1 ? "With the change below, the signature is reproduced exactly." : "With the changes below, the signature is reproduced exactly.", given));
  else if (report.status === "unexplained") out.push(sealed("lost", "bad", "No known cause reproduces it", `Tried ${report.tried.combinations.toLocaleString("en")} combinations. None gives this signature.`, given));
  else out.push(sealed("none", "", "Cannot check the signature", report.problem ?? ""));

  if (otherSecret.value && report.explanation && !report.explanation.secretIndex)
    out.push(el("p", { class: "muted", text: "Signed with the first secret, not the other one you gave." }));
  if (inCode) out.push(...explanation(own!.explanation!, bytes));
  else if (report.explanation) out.push(...explanation(report.explanation, bytes));
  if (report.notes.length) out.push(el("h3", { text: "Notes" }), list(report.notes));
  if (report.remaining.length) out.push(el("h3", { text: "What is left" }), list(report.remaining));
  if (!report.explanation && report.expected)
    out.push(el("h3", { text: "What should be signed for your input" }), pre(report.expected.signedBytes), ...(report.expected.signature ? [el("p", { class: "muted", text: `This gives ${report.expected.signature}` })] : []));

  if (own && !inCode) {
    out.push(el("h3", { text: "The signature your code calculated" }));
    if (own.status === "unreadable") out.push(el("p", { text: "It cannot be read as a hex or base64 digest." }));
    else if (own.status === "unexplained") out.push(el("p", { text: "No known mistake reproduces it from this secret and body." }));
    else if (own.status === "same")
      out.push(el("p", { text: right ? "It is right. Look at how your code compares the two values, and at its timestamp check." : "It is right for this input, so the secret, body or header is not the one the sender used." }));
    else out.push(...explanation(own.explanation!, bytes));
  }

  if (report.status !== "valid" || own) out.push(...fix(report));
  const docs = el("p", { class: "muted" }, "Provider docs: ");
  report.scheme.docs.forEach((d, i) => {
    const a = el("a", { text: d.label }) as HTMLAnchorElement;
    a.href = d.url;
    a.rel = "noreferrer";
    a.target = "_blank";
    docs.append(i ? ", " : "", a);
  });
  out.push(docs);
  result.replaceChildren(...out);
}

function explanation(e: Explanation, given: Bytes): Node[] {
  const out: Node[] = e.causes.map((c) =>
    el(
      "article",
      { class: "cause" },
      el("h3", { text: c.title }),
      el("p", { class: "how", text: `Reproduced with: ${c.change}.` }),
      ...(c.sameAs.length ? [el("p", { class: "muted", text: `The same bytes also come from: ${c.sameAs.join("; ")}.` })] : []),
      ...(c.id === "newline" && kind.value === "text" ? [el("p", { class: "muted", text: "You pasted the body as text, and a text box changes line endings. Check with a file before you blame your code." })] : []),
      el("p", { text: c.meaning }),
      el("p", { text: c.fix }),
    ),
  );
  if (e.bodyDiffersAt !== undefined)
    out.push(el("h3", { text: "Under the loupe" }), loupe(e.signedBody, given, compare(e.signedBody, given).differences, ["Signed", "Yours"]));
  out.push(el("h3", { text: `Exact signed bytes (${e.signedBytes.length.toLocaleString("en")})` }), pre(e.signedBytes));
  return out;
}

function fix(report: Report): Node[] {
  const select = el("select") as HTMLSelectElement;
  select.setAttribute("aria-label", "Framework");
  for (const [id, name] of Object.entries(FRAMEWORKS)) {
    const option = el("option", { text: name }) as HTMLOptionElement;
    option.value = id;
    select.append(option);
  }
  select.value = framework;
  const code = el("pre", { class: "code" });
  code.tabIndex = 0;
  const draw = () => {
    framework = select.value as Framework;
    code.textContent = snippet(report.scheme, framework).code;
  };
  select.addEventListener("change", draw);
  draw();
  return [el("div", { class: "row" }, el("h3", { text: "Code that checks it correctly" }), select), code];
}

const list = (items: string[]) => el("ul", {}, ...items.map((text) => el("li", { text })));
const pre = (bytes: Bytes) => {
  const node = el("pre", { text: visible(bytes, 20000) });
  node.tabIndex = 0;
  return node;
};

// Made-up values, signed here in the page.
const EXAMPLE_SECRET = "whsec_example_not_a_real_secret";
const EXAMPLE_BODY = '{"id":"evt_example","type":"invoice.paid","data":{"amount":4200,"currency":"eur","customer":"Zoë"}}';

async function example(name: string, move = true): Promise<void> {
  clear();
  const id: SchemeId = name === "computed" ? "shopify" : name === "wrong" ? "github" : "stripe";
  const key = id === "stripe" ? EXAMPLE_SECRET : "example-not-a-real-secret";
  const headers = await sign(SCHEMES[id], key, utf8(EXAMPLE_BODY));
  document.querySelector<HTMLInputElement>(`input[name=scheme][value=${id}]`)!.checked = true;
  kind.value = "text";
  update();
  secret.value = name === "secret" ? `${key}\n` : name === "wrong" ? "another-made-up-secret" : key;
  signature.value = headers[SCHEMES[id].signatureHeader]!;
  body.value = name === "json" ? JSON.stringify(JSON.parse(EXAMPLE_BODY), null, 2) : EXAMPLE_BODY;
  otherSecret.value = "";
  computed.value = name === "computed" ? (await sign({ ...SCHEMES.razorpay }, key, utf8(EXAMPLE_BODY)))["x-razorpay-signature"]! : "";
  $<HTMLDetailsElement>("computed-part").open = name === "computed";
  for (const b of document.querySelectorAll<HTMLButtonElement>("[data-example]")) b.setAttribute("aria-pressed", String(b.dataset.example === name));
  await run(move);
}

/** Puts a request into the form, and says under the field it came from what is left to do. The secret stays empty. */
function fill(headers: Record<string, string>, request: { base64?: string; path?: string; url?: string }, help: HTMLElement, notes: string[] = []): void {
  const id = detectScheme(headers);
  if (id) document.querySelector<HTMLInputElement>(`input[name=scheme][value=${id}]`)!.checked = true;
  if (request.base64 !== undefined) {
    // Text that survives a text box is shown as text, and anything else as base64.
    const text = decodeUtf8(fromBase64(request.base64)!);
    const plain = text !== undefined && !/[\r\0]/.test(text);
    kind.value = plain ? "text" : "base64";
    body.value = plain ? text : request.base64;
  }
  update();
  const scheme = SCHEMES[chosen()];
  signature.value = (id && [scheme.signatureHeader, ...scheme.otherHeaders.map((h) => h.name)].map((n) => headers[n]).find((v) => v !== undefined)) || "";
  timestamp.value = (id && scheme.timestampHeader && headers[scheme.timestampHeader]) || "";
  messageId.value = (id && scheme.idHeader && headers[scheme.idHeader]) || "";
  const signsUrl = id !== undefined && scheme.template.includes("{url}");
  const guessed = request.url === undefined;
  address.value = (signsUrl && (request.url ?? guessUrl(headers, request.path ?? "/"))) || "";
  help.textContent = [
    id
      ? `Loaded a ${scheme.name} request. ${signsUrl && guessed ? "The address was worked out from the headers, so check it against the one set at the sender. " : ""}${request.base64 === undefined ? "It has no body, so add the raw body. " : ""}Type the ${scheme.publicKey ? "public key" : "secret"}, then press "Find the cause".`
      : `Loaded the ${request.base64 === undefined ? "headers" : "body"}. The headers do not show who sent it, so choose the sender and paste the signature yourself.`,
    ...notes,
  ].join(" ");
  stale.hidden = false;
}

function loadRequest(): void {
  const field = $<HTMLTextAreaElement>("request");
  const text = field.value;
  const help = $<HTMLElement>("request-help");
  try {
    const request = parseRequest(utf8(text));
    clear();
    field.value = text;
    fill(request.headers, { base64: request.body && toBase64(request.body), path: request.path, url: request.url }, help, request.notes);
    secret.focus();
  } catch (error) {
    help.textContent = (error as Error).message;
  }
}

/** Fills the form from a file written by "hookwhy listen". The file holds no secret, and none is filled in. */
async function loadCaptureFile(): Promise<void> {
  const help = $<HTMLElement>("capture-help");
  const picked = capture.files?.[0];
  if (!picked) return;
  // A made-up secret from an example must not stay next to a real request.
  if (document.querySelector("[data-example][aria-pressed=true]")) clear();
  try {
    if (picked.size > 40 * 1024 * 1024) throw new Error("too large");
    const value = JSON.parse(await picked.text()) as { version?: unknown; headers?: unknown; bodyBase64?: unknown; path?: unknown };
    const pairs = Array.isArray(value.headers) ? value.headers : undefined;
    const ok = value.version === 1 && typeof value.bodyBase64 === "string" && pairs?.every((p) => Array.isArray(p) && typeof p[0] === "string" && typeof p[1] === "string");
    if (!ok || fromBase64(value.bodyBase64 as string) === undefined) throw new Error("not a capture");
    const headers = Object.fromEntries([...(pairs as [string, string][])].reverse().map(([k, v]) => [k.toLowerCase(), v]));
    fill(headers, { base64: value.bodyBase64 as string, path: typeof value.path === "string" ? value.path : "/" }, help);
  } catch {
    help.textContent = "This file is not a request saved by hookwhy listen.";
  }
  capture.value = "";
}

/** A chosen file wins over the text box, because its bytes are exact. */
const copyOf = async (text: HTMLTextAreaElement, picked: HTMLInputElement): Promise<Bytes> => (picked.files?.[0] ? new Uint8Array(await picked.files[0].arrayBuffer()) : utf8(text.value));

async function runCompare(): Promise<void> {
  const out = $<HTMLElement>("compare-result");
  const [theirs, yours] = await Promise.all([copyOf(sent, sentFile), copyOf(received, receivedFile)]);
  if (!theirs.length && !yours.length) return out.replaceChildren(verdict("", "Nothing to compare yet", "Paste the two copies, or choose a file for each."));
  const c = compare(theirs, yours);
  if (c.same) return out.replaceChildren(verdict("good", "The two copies are the same", `Both are ${c.sentLength.toLocaleString("en")} bytes, equal byte for byte.`));
  const count = c.differences.length;
  const nodes: Node[] = [
    verdict("bad", `They differ in ${count.toLocaleString("en")} place${count === 1 ? "" : "s"}`, `The sender's copy is ${c.sentLength.toLocaleString("en")} bytes. Yours is ${c.receivedLength.toLocaleString("en")} bytes.`),
  ];
  for (const k of c.explainedBy)
    nodes.push(
      el(
        "article",
        { class: "cause" },
        el("h3", { text: k.title }),
        el("p", { class: "how", text: `${k.appliedTo === "received" ? "The sender's copy is your copy with" : "Your copy is the sender's copy with"}: ${k.change}.` }),
        el("p", { text: k.fix }),
      ),
    );
  if (!c.explainedBy.length) nodes.push(el("p", { text: "No single known change turns one copy into the other." }));
  if (!c.aligned) nodes.push(el("p", { class: "muted", text: "The copies differ too much to line up, so the whole stretch that differs is shown as one block." }));
  nodes.push(loupe(theirs, yours, c.differences, ["Sender", "Yours"]));
  out.replaceChildren(...nodes);
}

$<HTMLButtonElement>("request-go").addEventListener("click", loadRequest);
capture.addEventListener("change", () => void loadCaptureFile());
$<HTMLButtonElement>("compare-go").addEventListener("click", () => void runCompare());
for (const [picked, text] of [[sentFile, sent], [receivedFile, received]] as const) {
  // Only one of the two counts, so the other is emptied.
  picked.addEventListener("change", () => void (picked.files?.length && (text.value = "")));
  text.addEventListener("input", () => (picked.value = ""));
}
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-example]")) button.addEventListener("click", () => void example(button.dataset.example!));
$<HTMLButtonElement>("reveal").addEventListener("click", (event) => {
  const shown = secret.classList.toggle("shown");
  const button = event.currentTarget as HTMLButtonElement;
  button.textContent = shown ? "Hide" : "Show";
  button.setAttribute("aria-pressed", String(shown));
});
kind.addEventListener("change", update);
$("template").addEventListener("input", update);
go.addEventListener("click", () => void run());
document.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) void run();
});
for (const event of ["input", "change"])
  $<HTMLElement>("letter").addEventListener(event, (e) => {
    if ((e.target as HTMLElement).id === "request") return;
    stale.hidden = false;
    for (const b of document.querySelectorAll("[data-example]")) b.setAttribute("aria-pressed", "false");
  });
$<HTMLButtonElement>("clear").addEventListener("click", () => {
  clear();
  secret.focus();
});
// Also covers the copy a browser keeps for its back button.
addEventListener("pagehide", clear);

function clear(): void {
  for (const field of [secret, signature, body, computed, otherSecret, sent, received]) field.value = "";
  $<HTMLTextAreaElement>("request").value = "";
  timestamp.value = "";
  messageId.value = "";
  address.value = "";
  endpoint.value = "";
  file.value = "";
  capture.value = "";
  sentFile.value = "";
  receivedFile.value = "";
  result.replaceChildren();
  $<HTMLElement>("compare-result").replaceChildren();
  for (const b of document.querySelectorAll("[data-example]")) b.setAttribute("aria-pressed", "false");
  stale.hidden = true;
  start();
}

function start(): void {
  result.replaceChildren(sealed("none", "", "No letter on the desk yet", "Fill in the request and press \"Find the cause\", or pick one of the broken examples."));
}
update();
// The page opens on a made-up broken request, so the first thing to see is a result.
void example("json", false);
