import { type Bytes, visible } from "../src/core/bytes.js";
import type { Difference } from "../src/core/compare.js";
import { button, el } from "./dom.js";

const SIDE = 9;

function cell(bytes: Bytes, at: number, large = false): HTMLElement {
  const value = bytes[at];
  if (value === undefined) return el("span", { class: "byte empty" });
  const text = value === 0x20 ? (large ? "space" : "␣") : visible(bytes.subarray(at, at + 1));
  return el("span", { class: text.length > 4 ? "byte long" : "byte" }, el("b", { text }), el("i", { text: value.toString(16).padStart(2, "0") }));
}

/** Two rows of bytes under a lens. The lens sits on a difference and steps to the next one. */
export function loupe(sent: Bytes, received: Bytes, differences: Difference[], names: [string, string]): HTMLElement {
  const root = el("div", { class: "loupe" });
  const view = el("div", { class: "glass" });
  const where = el("p", { class: "where" });
  where.setAttribute("aria-live", "polite");
  const words = el("dl", { class: "words" });
  let k = 0;
  const row = (bytes: Bytes, at: number, part: Bytes, name: string) => {
    const before = el("span", { class: "strip before" });
    for (let i = at - SIDE; i < at; i++) before.append(cell(bytes, i));
    const after = el("span", { class: "strip after" });
    // With nothing on this side, the bytes go on at the same place.
    const next = at + (part.length ? 1 : 0);
    for (let i = next; i < next + SIDE; i++) after.append(cell(bytes, i));
    const here = part.length ? cell(bytes, at, true) : el("span", { class: "byte long" }, el("b", { text: at < bytes.length ? "nothing" : "end" }));
    return el("div", { class: "side" }, el("span", { class: "name", text: name }), before, el("span", { class: "spot" }, here), after);
  };
  const back = button("Previous", "plain", () => step(-1));
  const on = button("Next", "plain", () => step(1));
  const draw = () => {
    const d = differences[k]!;
    // Spaces at either end cannot be seen, so they are written as marks.
    const show = (b: Bytes) => (b.length ? visible(b, 200).replace(/^ +| +$/g, (s) => "␣".repeat(s.length)) : "(nothing)");
    const rows = [row(sent, d.sentAt, d.sent, names[0]), row(received, d.receivedAt, d.received, names[1])];
    // The rows say the same as the words below, so a screen reader gets the words only.
    for (const r of rows) r.setAttribute("aria-hidden", "true");
    view.replaceChildren(...rows);
    where.textContent = `Difference ${(k + 1).toLocaleString("en")} of ${differences.length.toLocaleString("en")}, at byte ${d.sentAt.toLocaleString("en")} of ${names[0].toLowerCase()}, byte ${d.receivedAt.toLocaleString("en")} of ${names[1].toLowerCase()}`;
    words.replaceChildren(el("dt", { text: names[0] }), el("dd", {}, el("code", { text: show(d.sent) })), el("dt", { text: names[1] }), el("dd", {}, el("code", { text: show(d.received) })));
    back.disabled = k === 0;
    on.disabled = k === differences.length - 1;
  };
  const step = (by: number) => {
    k += by;
    draw();
  };
  const bar = el("div", { class: "row" }, where);
  if (differences.length > 1) bar.append(el("span", { class: "steps" }, back, on));
  root.append(view, bar, words);
  draw();
  return root;
}
