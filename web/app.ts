import { type Bytes, fromBase64, utf8, visible } from "../src/core/bytes.js";
import { type Explanation, explain, type Report, type VerifyInput } from "../src/core/explain.js";
import { SCHEMES, type SchemeId } from "../src/core/schemes.js";
import { sign } from "../src/core/sign.js";
import { type Framework, FRAMEWORKS, snippet } from "../src/core/snippets.js";
import type { Algorithm } from "../src/core/hmac.js";

const $ = <T extends HTMLElement = HTMLInputElement>(id: string): T => document.getElementById(id) as T;
const secret = $<HTMLTextAreaElement>("secret");
const signature = $<HTMLTextAreaElement>("signature");
const timestamp = $("timestamp");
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
  const timed = scheme.id === "slack" || (generic && $("template").value.includes("{timestamp}"));
  $<HTMLElement>("timestamp-field").hidden = !timed;
  $<HTMLElement>("timestamp-label").textContent = generic ? "Timestamp" : "X-Slack-Request-Timestamp header";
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
  computed.value = name === "computed" ? (await sign({ ...SCHEMES.razorpay }, key, utf8(EXAMPLE_BODY)))["x-razorpay-signature"]! : "";
  document.querySelector("details")!.open = name === "computed";
  await run();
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
// Also covers the copy a browser keeps for its back button.
addEventListener("pagehide", () => {
  for (const field of [secret, signature, body, computed]) field.value = "";
  timestamp.value = "";
  file.value = "";
  result.replaceChildren();
  start();
});

function start(): void {
  result.replaceChildren(verdict("", "Nothing checked yet", "Fill in the request, or load a broken example to see how it works."));
}
start();
update();
