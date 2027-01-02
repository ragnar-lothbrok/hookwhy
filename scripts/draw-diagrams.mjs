// Writes each diagram twice from one definition: an editable .drawio file and the
// .svg picture the README shows. Run it after changing a diagram here.
import { mkdir, writeFile } from "node:fs/promises";

const DIR = new URL("../docs/diagrams/", import.meta.url);
const LOOK = {
  group: { fill: "#f6f8fa", stroke: "#8c959f" },
  ours: { fill: "#ddf4ff", stroke: "#0969da" },
  data: { fill: "#fff8c5", stroke: "#9a6700" },
  other: { fill: "#ffffff", stroke: "#57606a" },
  good: { fill: "#dafbe1", stroke: "#1a7f37" },
  bad: { fill: "#ffebe9", stroke: "#cf222e" },
};

// box: [id, look, x, y, width, height, title, small text]. edge: [from, to, points, label, label position, dashed].
const DIAGRAMS = {
  architecture: {
    title: "hookwhy: the parts and what talks to what",
    size: [1000, 620],
    groups: [
      ["browser", 20, 20, 300, 250, "Your browser: nothing leaves it"],
      ["computer", 360, 20, 620, 380, "Your computer"],
      ["outside", 20, 460, 960, 130, "Outside the project"],
    ],
    boxes: [
      ["pagecore", "ours", 40, 65, 260, 60, "Core, bundled in", "the same code as on the right"],
      ["page", "ours", 40, 180, 260, 60, "Web page", "one HTML file, no requests allowed"],
      ["core", "ours", 760, 65, 200, 65, "Core module", "src/core, no dependencies"],
      ["cli", "ours", 390, 180, 200, 70, "Command line tool", "src/cli"],
      ["app", "other", 760, 180, 200, 70, "Your local app", "the code being debugged"],
      ["captures", "data", 390, 300, 200, 70, "Capture files", ".hookwhy, one JSON file each"],
      ["listen", "ours", 760, 300, 200, 70, "hookwhy listen", "127.0.0.1 only"],
      ["pages", "other", 40, 505, 130, 60, "GitHub Pages", "page and docs"],
      ["actions", "other", 300, 505, 130, 60, "GitHub Actions", "runs the tests"],
      ["sender", "other", 740, 505, 220, 60, "Webhook sender", "Stripe, GitHub, Twilio and others"],
    ],
    edges: [
      ["page", "pagecore", [[170, 180], [170, 125]], "calls", [200, 156]],
      ["cli", "core", [[490, 180], [490, 97], [760, 97]], "verify, compare, fix", [625, 88]],
      ["cli", "app", [[590, 205], [760, 205]], "replay", [675, 196]],
      ["cli", "listen", [[590, 232], [690, 232], [690, 318], [760, 318]], "starts", [718, 280]],
      ["listen", "app", [[860, 300], [860, 250]], "with --forward", [908, 280]],
      ["captures", "cli", [[490, 300], [490, 250]], "read", [515, 279]],
      ["listen", "captures", [[760, 350], [590, 350]], "writes each request", [668, 368]],
      ["captures", "page", [[390, 335], [340, 335], [340, 210], [300, 210]], "a file you pick", [292, 318], true],
      ["sender", "listen", [[860, 505], [860, 370]], "POST, through your own tunnel", [748, 434]],
      ["pages", "page", [[105, 505], [105, 240]], "serves it once", [158, 380]],
      ["actions", "pages", [[300, 535], [170, 535]], "publishes", [235, 526]],
    ],
  },
  "how-a-check-works": {
    title: "hookwhy: how one check works",
    size: [1000, 470],
    groups: [],
    boxes: [
      ["input", "data", 20, 40, 210, 70, "Secret, raw body, headers", "and the address, for some"],
      ["read", "ours", 280, 40, 200, 70, "Read the signature", "pick the scheme, decode it"],
      ["first", "ours", 530, 40, 200, 70, "Check as given", "HMAC, or the public key"],
      ["valid", "good", 790, 40, 190, 70, "Valid", "or too old, by its timestamp"],
      ["cannot", "other", 280, 180, 200, 70, "Cannot check", "signature missing or unreadable"],
      ["one", "ours", 530, 180, 200, 70, "Try one change", "body, secret, address, message"],
      ["explained", "good", 790, 250, 190, 70, "Explained", "cause, fix and signed bytes"],
      ["two", "ours", 530, 320, 200, 70, "Try two together", "for bodies up to 1 MB"],
      ["unexplained", "bad", 280, 320, 200, 70, "Unexplained", "lists what is left to check"],
    ],
    edges: [
      ["input", "read", [[230, 75], [280, 75]]],
      ["read", "first", [[480, 75], [530, 75]]],
      ["first", "valid", [[730, 75], [790, 75]], "fits", [760, 66]],
      ["read", "cannot", [[380, 110], [380, 180]], "no digest", [415, 150]],
      ["first", "one", [[630, 110], [630, 180]], "no fit", [660, 150]],
      ["one", "explained", [[730, 215], [885, 215], [885, 250]], "fits", [805, 206]],
      ["one", "two", [[630, 250], [630, 320]], "none fits", [663, 290]],
      ["two", "explained", [[730, 355], [885, 355], [885, 320]], "fits", [805, 373]],
      ["two", "unexplained", [[530, 355], [480, 355]], "none", [505, 346]],
    ],
  },
};

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const edgeBox = (x, y, w, h, [px, py]) => [(px - x) / w, (py - y) / h];

function drawio(name, d) {
  const cells = [];
  const vertex = (id, value, style, x, y, w, h) =>
    cells.push(`<mxCell id="${id}" value="${esc(value)}" style="${style}" vertex="1" parent="1"><mxGeometry x="${x}" y="${y}" width="${w}" height="${h}" as="geometry"/></mxCell>`);
  const colours = (look) => `fillColor=${LOOK[look].fill};strokeColor=${LOOK[look].stroke};fontColor=#1f2328;`;
  for (const [id, x, y, w, h, title] of d.groups) vertex(id, title, `rounded=1;arcSize=3;html=1;dashed=1;verticalAlign=top;fontStyle=1;fontSize=14;${colours("group")}`, x, y, w, h);
  for (const [id, look, x, y, w, h, title, small] of d.boxes)
    vertex(id, `<b>${esc(title)}</b><br><font style="font-size: 12px">${esc(small)}</font>`, `rounded=1;arcSize=10;html=1;whiteSpace=wrap;fontSize=14;${colours(look)}`, x, y, w, h);
  const box = Object.fromEntries(d.boxes.map(([id, , x, y, w, h]) => [id, [x, y, w, h]]));
  d.edges.forEach(([from, to, points, label, at, dashed], i) => {
    const [ex, ey] = edgeBox(...box[from], points[0]);
    const [nx, ny] = edgeBox(...box[to], points.at(-1));
    const style = `edgeStyle=none;rounded=0;html=1;endArrow=block;strokeColor=#57606a;${dashed ? "dashed=1;" : ""}exitX=${ex};exitY=${ey};exitDx=0;exitDy=0;entryX=${nx};entryY=${ny};entryDx=0;entryDy=0;`;
    const turns = points.slice(1, -1).map(([x, y]) => `<mxPoint x="${x}" y="${y}"/>`).join("");
    cells.push(`<mxCell id="edge${i}" style="${style}" edge="1" parent="1" source="${from}" target="${to}"><mxGeometry relative="1" as="geometry">${turns ? `<Array as="points">${turns}</Array>` : ""}</mxGeometry></mxCell>`);
    if (label) vertex(`label${i}`, label, "text;html=1;align=center;verticalAlign=middle;fontSize=12;fontColor=#57606a;", at[0] - 90, at[1] - 14, 180, 20);
  });
  return `<mxfile host="app.diagrams.net"><diagram id="${name}" name="${esc(d.title)}"><mxGraphModel dx="0" dy="0" grid="1" gridSize="10" page="1" pageWidth="${d.size[0]}" pageHeight="${d.size[1]}" background="#ffffff"><root><mxCell id="0"/><mxCell id="1" parent="0"/>\n${cells.join("\n")}\n</root></mxGraphModel></diagram></mxfile>\n`;
}

function svg(d) {
  const [w, h] = d.size;
  const out = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" font-family="Helvetica, Arial, sans-serif" fill="#1f2328">`,
    `<title>${esc(d.title)}</title>`,
    `<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L10 5L0 10z" fill="#57606a"/></marker></defs>`,
    `<rect width="${w}" height="${h}" fill="#ffffff"/>`,
  ];
  const rect = (look, x, y, bw, bh, extra = "") => out.push(`<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="7" fill="${LOOK[look].fill}" stroke="${LOOK[look].stroke}"${extra}/>`);
  for (const [, x, y, bw, bh, title] of d.groups) {
    rect("group", x, y, bw, bh, ` stroke-dasharray="4 4"`);
    out.push(`<text x="${x + bw / 2}" y="${y + 24}" text-anchor="middle" font-size="14" font-weight="bold">${esc(title)}</text>`);
  }
  for (const [, , points, label, at, dashed] of d.edges) {
    out.push(`<path d="M${points.map((p) => p.join(" ")).join("L")}" fill="none" stroke="#57606a" stroke-width="1.5"${dashed ? ` stroke-dasharray="5 4"` : ""} marker-end="url(#arrow)"/>`);
    if (label) out.push(`<text x="${at[0]}" y="${at[1]}" text-anchor="middle" font-size="12" fill="#57606a">${esc(label)}</text>`);
  }
  for (const [, look, x, y, bw, bh, title, small] of d.boxes) {
    rect(look, x, y, bw, bh);
    out.push(`<text x="${x + bw / 2}" y="${y + bh / 2 - 4}" text-anchor="middle" font-size="14" font-weight="bold">${esc(title)}</text>`);
    out.push(`<text x="${x + bw / 2}" y="${y + bh / 2 + 15}" text-anchor="middle" font-size="12">${esc(small)}</text>`);
  }
  return `${out.join("\n")}\n</svg>\n`;
}

/** Every file, by name. The test compares these with what is in the folder. */
export const files = Object.fromEntries(Object.entries(DIAGRAMS).flatMap(([name, d]) => [[`${name}.drawio`, drawio(name, d)], [`${name}.svg`, svg(d)]]));

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  await mkdir(DIR, { recursive: true });
  for (const [name, text] of Object.entries(files)) await writeFile(new URL(name, DIR), text);
  console.log(`Wrote ${Object.keys(files).join(", ")}`);
}
