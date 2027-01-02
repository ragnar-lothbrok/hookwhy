import { type Bytes, fromBase64, utf8, visible } from "../src/core/bytes.js";
import { compare } from "../src/core/compare.js";
import { type Explanation, explain, type Report, type VerifyInput } from "../src/core/explain.js";
import { guessUrl } from "../src/core/address.js";
import { detectScheme, SCHEMES, type SchemeId } from "../src/core/schemes.js";
import { sign } from "../src/core/sign.js";
import { type Framework, FRAMEWORKS, snippet } from "../src/core/snippets.js";
import type { Algorithm } from "../src/core/hmac.js";

const $ = <T extends HTMLElement = HTMLInputElement>(id: string): T => document.getElementById(id) as T;
const secret = $<HTMLTextAreaElement>("secret");
const signature = $<HTMLTextAreaElement>("signature");
const timestamp = $("timestamp");
const messageId = $("message-id");
const address = $("url");
const otherSecret = $<HTMLTextAreaElement>("other-secret");
const capture = $("capture");
const sent = $<HTMLTextAreaElement>("sent");
const received = $<HTMLTextAreaElement>("received");
const body = $<HTMLTextAreaElement>("body");
const kind = $<HTMLSelectElement>("body-kind");
const file = $("file");
const computed = $<HTMLTextAreaElement>("computed");
const result = $<HTMLElement>("result");
const go = $<HTMLButtonElement>("go");

let framework: Framework = "express";

/** Builds an element from text only, so nothing pasted is ever treated as HTML. */
function el(tag: string, props: { class?: string; text?: string } = {}, ...children: (Node | string)[]): HTMLElement {
  const node = document.createElement(tag);
  if (props.class) node.className = props.class;
  if (props.text !== undefined) node.textContent = props.text;
  node.append(...children);
  return node;
}

for (const scheme of Object.values(SCHEMES)) {
  const input = el("input") as HTMLInputElement;
  input.type = "radio";
  input.name = "scheme";
  input.value = scheme.id;
  input.checked = scheme.id === "stripe";
  input.addEventListener("change", update);
  $<HTMLElement>("schemes").append(el("label", {}, input, el("span", { text: scheme.name })));
}

const chosen = () => document.querySelector<HTMLInputElement>("input[name=scheme]:checked")!.value as SchemeId;

function update(): void {
  const scheme = SCHEMES[chosen()];
  const generic = scheme.id === "generic";
  $<HTMLElement>("generic").hidden = !generic;
  const timed = generic ? $("template").value.includes("{timestamp}") : scheme.timestampHeader !== undefined;
  $<HTMLElement>("timestamp-field").hidden = !timed;
  $<HTMLElement>("timestamp-label").textContent = generic ? "Timestamp" : `${title(scheme.timestampHeader ?? "timestamp")} header`;
  $<HTMLElement>("id-field").hidden = generic ? !$("template").value.includes("{id}") : scheme.idHeader === undefined;
  $<HTMLElement>("url-field").hidden = !(generic ? $("template").value : scheme.template).includes("{url}");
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

async function run(): Promise<void> {
  go.disabled = true;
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
      otherSecrets: otherSecret.value ? [otherSecret.value] : [],
      computed: computed.value,
      generic: {
        algorithm: $<HTMLSelectElement>("algorithm").value as Algorithm,
        encoding: $<HTMLSelectElement>("encoding").value as "hex" | "base64",
        prefix: $("prefix").value,
        template: $("template").value,
      },
    };
    show(await explain(input), bytes);
  } catch (error) {
    result.replaceChildren(verdict("", "Cannot check yet", (error as Error).message));
  } finally {
    go.disabled = false;
  }
  $<HTMLElement>("status").textContent = [...result.querySelectorAll(".verdict h2, .cause h3")].map((h) => h.textContent).join(". ");
  if (matchMedia("(max-width: 820px)").matches) result.scrollIntoView({ block: "start" });
}

const verdict = (tone: string, heading: string, text: string) => el("div", { class: `verdict ${tone}` }, el("h2", { text: heading }), el("p", { text }));

function show(report: Report, given: Bytes): void {
  const out: Node[] = [];
  const count = report.explanation?.causes.length ?? 0;
  const own = report.computed;
  const right = report.status === "valid" || report.status === "outside-tolerance";
  const inCode = report.status === "valid" && own?.status === "explained";
  if (inCode) out.push(verdict("bad", "The request is fine. The mistake is in your code.", "The sender's signature matches this secret and body. Your code's signature is reproduced with the change below."));
  else if (report.status === "valid") out.push(verdict("good", "The signature matches", "The secret and body are the ones the sender used."));
  else if (report.status === "outside-tolerance") out.push(verdict("bad", "The digest matches, but the time does not", "Code that checks the timestamp will reject this request."));
  else if (report.status === "explained") out.push(verdict("bad", count === 1 ? "Found the cause" : `Found ${count} causes together`, "With the changes below, the signature is reproduced exactly."));
  else if (report.status === "unexplained") out.push(verdict("bad", "No known cause reproduces it", `Tried ${report.tried.combinations.toLocaleString("en")} combinations. None gives this signature.`));
  else out.push(verdict("", "Cannot check the signature", report.problem ?? ""));

  if (otherSecret.value && report.explanation && !report.explanation.secretIndex)
    out.push(el("p", { class: "muted", text: "Signed with the first secret, not the other one you gave." }));
  if (inCode) out.push(...explanation(own!.explanation!, given));
  else if (report.explanation) out.push(...explanation(report.explanation, given));
  if (report.notes.length) out.push(el("h3", { text: "Notes" }), list(report.notes));
  if (report.remaining.length) out.push(el("h3", { text: "What is left" }), list(report.remaining));
  if (!report.explanation && report.expected)
    out.push(el("h3", { text: "What should be signed for your input" }), pre(report.expected.signedBytes), el("p", { class: "muted", text: `This gives ${report.expected.signature}` }));

  if (own && !inCode) {
    out.push(el("h3", { text: "The signature your code calculated" }));
    if (own.status === "unreadable") out.push(el("p", { text: "It cannot be read as a hex or base64 digest." }));
    else if (own.status === "unexplained") out.push(el("p", { text: "No known mistake reproduces it from this secret and body." }));
    else if (own.status === "same")
      out.push(el("p", { text: right ? "It is right. Look at how your code compares the two values, and at its timestamp check." : "It is right for this input, so the secret, body or header is not the one the sender used." }));
    else out.push(...explanation(own.explanation!, given));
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
  if (e.bodyDiffersAt !== undefined) {
    const at = e.bodyDiffersAt;
    const side = (b: Bytes) => {
      const code = el("code", { text: visible(b.subarray(Math.max(0, at - 14), at)) });
      code.append(el("mark", { text: at < b.length ? visible(b.subarray(at, at + 1)) : "end" }), visible(b.subarray(at + 1, at + 22)));
      return code;
    };
    out.push(
      el("h3", { text: `First difference, at byte ${at.toLocaleString("en")}` }),
      el("div", { class: "diff" }, el("span", { text: "Signed" }), side(e.signedBody), el("span", { text: "Yours" }), side(given)),
    );
  }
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

async function example(name: string): Promise<void> {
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
  document.querySelector("details")!.open = name === "computed";
  await run();
}

/** Fills the form from a file written by "hookwhy listen". The file holds no secret, and none is filled in. */
async function loadCaptureFile(): Promise<void> {
  const help = $<HTMLElement>("capture-help");
  const picked = capture.files?.[0];
  if (!picked) return;
  try {
    if (picked.size > 40 * 1024 * 1024) throw new Error("too large");
    const value = JSON.parse(await picked.text()) as { version?: unknown; headers?: unknown; bodyBase64?: unknown; path?: unknown };
    const pairs = Array.isArray(value.headers) ? value.headers : undefined;
    const ok = value.version === 1 && typeof value.bodyBase64 === "string" && pairs?.every((p) => Array.isArray(p) && typeof p[0] === "string" && typeof p[1] === "string");
    if (!ok || fromBase64(value.bodyBase64 as string) === undefined) throw new Error("not a capture");
    const headers = Object.fromEntries([...(pairs as [string, string][])].reverse().map(([k, v]) => [k.toLowerCase(), v]));
    const id = detectScheme(headers);
    if (id) document.querySelector<HTMLInputElement>(`input[name=scheme][value=${id}]`)!.checked = true;
    kind.value = "base64";
    body.value = value.bodyBase64 as string;
    update();
    const scheme = SCHEMES[chosen()];
    signature.value = (id && [scheme.signatureHeader, ...scheme.otherHeaders.map((h) => h.name)].map((n) => headers[n]).find((v) => v !== undefined)) || "";
    timestamp.value = (id && scheme.timestampHeader && headers[scheme.timestampHeader]) || "";
    messageId.value = (id && scheme.idHeader && headers[scheme.idHeader]) || "";
    const signsUrl = id !== undefined && scheme.template.includes("{url}");
    address.value = (signsUrl && guessUrl(headers, typeof value.path === "string" ? value.path : "/")) || "";
    help.textContent = id
      ? `Loaded a ${scheme.name} request. ${signsUrl ? "The address was worked out from the headers, so check it against the one set at the sender. " : ""}Type the secret, then press "Find the cause".`
      : "Loaded the body. The headers do not show who sent it, so choose the sender and paste the signature yourself.";
  } catch {
    help.textContent = "This file is not a request saved by hookwhy listen.";
  }
  capture.value = "";
}

function runCompare(): void {
  const out = $<HTMLElement>("compare-result");
  const c = compare(utf8(sent.value), utf8(received.value));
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
  const show = (b: Bytes) => (b.length ? visible(b, 200) : "(nothing)");
  for (const d of c.differences.slice(0, 50))
    nodes.push(
      el("h3", { text: `At byte ${d.sentAt.toLocaleString("en")} of the sender's copy, byte ${d.receivedAt.toLocaleString("en")} of yours` }),
      el("div", { class: "diff" }, el("span", { text: "Sender" }), el("code", { text: show(d.sent) }), el("span", { text: "Yours" }), el("code", { text: show(d.received) })),
    );
  if (count > 50) nodes.push(el("p", { class: "muted", text: `${(count - 50).toLocaleString("en")} more are not shown.` }));
  out.replaceChildren(...nodes);
}

capture.addEventListener("change", () => void loadCaptureFile());
$<HTMLButtonElement>("compare-go").addEventListener("click", runCompare);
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
// Also covers the copy a browser keeps for its back button.
addEventListener("pagehide", () => {
  for (const field of [secret, signature, body, computed, otherSecret, sent, received]) field.value = "";
  timestamp.value = "";
  messageId.value = "";
  address.value = "";
  file.value = "";
  capture.value = "";
  result.replaceChildren();
  $<HTMLElement>("compare-result").replaceChildren();
  start();
});

function start(): void {
  result.replaceChildren(verdict("", "Nothing checked yet", "Fill in the request, or load a broken example to see how it works."));
}
start();
update();
