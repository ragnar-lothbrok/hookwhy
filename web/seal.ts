import { type Bytes, fromBase64, fromHex } from "../src/core/bytes.js";

/**
 * The wax seal. It is a drawing of two digests: the outer marks are the sender's
 * signature, one mark for each byte, and the inner marks are what the input gives.
 * Equal digests give marks that mirror each other, so a match can be seen.
 */
export type SealState = "whole" | "aged" | "broken" | "lost" | "none";

const SVG = "http://www.w3.org/2000/svg";
function draw(tag: string, attributes: Record<string, string | number>, ...children: Element[]): SVGElement {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, String(value));
  node.append(...children);
  return node;
}

/** The longest hex or base64 digest in a header value such as "t=1,v1=abc". */
export function digestIn(text: string): Bytes | undefined {
  const found = (text.match(/[A-Za-z0-9+/]{27,}={0,2}/g) ?? []).sort((a, b) => b.length - a.length);
  for (const part of found) {
    const bytes = fromHex(part) ?? fromBase64(part);
    if (bytes && bytes.length >= 20) return bytes.length > 64 ? bytes.subarray(-64) : bytes;
  }
  return undefined;
}

const round = (n: number) => Math.round(n * 10) / 10;

/** An uneven blob of wax. The digest shapes it, so each signature has its own outline. */
function outline(digest: Bytes): string {
  const at = (i: number) => ((digest[i] ?? 0) / 255) * Math.PI * 2;
  const points = Array.from({ length: 90 }, (_, i) => {
    const a = (i / 90) * Math.PI * 2;
    const r = 101 + 4 * Math.sin(3 * a + at(0)) + 3.5 * Math.sin(5 * a + at(1)) + 1.5 * Math.sin(11 * a + at(2));
    return `${round(r * Math.cos(a))} ${round(r * Math.sin(a))}`;
  });
  return `M${points.join("L")}Z`;
}

/** One mark for each byte. A longer mark is a larger byte. */
function marks(digest: Bytes, from: number, direction: 1 | -1, name: string): SVGElement {
  const lines = [...digest].map((value, i) => {
    const a = (i / digest.length) * Math.PI * 2 - Math.PI / 2;
    const to = from + direction * (3 + (15 * value) / 255);
    return `M${round(from * Math.cos(a))} ${round(from * Math.sin(a))}L${round(to * Math.cos(a))} ${round(to * Math.sin(a))}`;
  });
  return draw("path", { class: name, d: lines.join("") });
}

const CRACK = "12,-130 -9,-82 11,-44 -13,-6 9,38 -8,80 12,130";
const PIECES: Record<"left" | "right" | "low" | "top", string> = {
  left: `${CRACK} -130,130 -130,-130`,
  right: `${CRACK} 130,130 130,-130`,
  low: "-13,-6 9,38 -8,80 12,130 130,130 130,6 70,16 34,-8",
  top: "12,-130 -9,-82 11,-44 -13,-6 34,-8 70,16 130,6 130,-130",
};

export function seal(state: SealState, label: string, sender?: Bytes, yours?: Bytes): SVGElement {
  const root = draw("svg", { class: `seal ${state}`, viewBox: "-125 -125 250 250", role: "img", "aria-label": label });
  const shape = outline(sender ?? new Uint8Array(3));
  if (state === "none") {
    root.append(draw("path", { class: "missing", d: shape }), draw("circle", { class: "missing", r: 78 }));
    return root;
  }
  const body = () => {
    const g = draw("g", {}, draw("path", { class: "wax", d: shape }), draw("circle", { class: "well-edge", r: 81 }), draw("circle", { class: "well", r: 79 }));
    if (sender) g.append(marks(sender, 74, -1, "mark"));
    if (yours) g.append(marks(yours, 34, 1, "mark given"));
    if (sender) g.append(marks(sender, 34, 1, "mark applied"));
    g.append(draw("circle", { class: "boss", r: 27 }), draw("path", { class: "sign", d: "M-13 -6H13M-13 6H13" }));
    g.append(draw("path", { class: "sign slash", d: "M8 -17L-8 17" }), draw("path", { class: "shine", d: "M-82 -38A90 90 0 0 1 -30 -85" }));
    return g;
  };
  const names = state === "broken" ? (["left", "right"] as const) : state === "lost" ? (["left", "low"] as const) : [];
  if (!names.length) {
    root.append(body());
    if (state === "aged") root.append(draw("path", { class: "hairline", d: "M-96 -30L-70 -22 -52 -34 -30 -16M98 24L74 30 60 20 40 34" }));
    return root;
  }
  const defs = draw("defs", {});
  const clip = (name: keyof typeof PIECES) => defs.append(draw("clipPath", { id: `seal-${name}` }, draw("polygon", { points: PIECES[name] })));
  root.append(defs);
  if (state === "lost") {
    clip("top");
    root.append(draw("g", { "clip-path": "url(#seal-top)" }, draw("path", { class: "missing", d: shape })));
  }
  for (const name of names) {
    clip(name);
    root.append(draw("g", { class: `piece ${name}` }, draw("g", { "clip-path": `url(#seal-${name})` }, body())));
  }
  return root;
}
