import { adviceFor } from "./advice.js";
import { type Bytes, equal } from "./bytes.js";
import { SCHEMES } from "./schemes.js";
import { bodyVariants, type CauseId } from "./variants.js";

/** One place where the two copies differ. Either side may be empty. */
export interface Difference {
  /** Offset in the sender's copy. */
  sentAt: number;
  /** Offset in your copy. */
  receivedAt: number;
  sent: Bytes;
  received: Bytes;
}

export interface KnownChange {
  id: CauseId;
  title: string;
  /** The change, in words that follow "with:". */
  change: string;
  /** "received": the sender's copy is your copy with the change. "sent": your copy is the sender's copy with the change. */
  appliedTo: "received" | "sent";
  fix: string;
}

export interface Comparison {
  same: boolean;
  sentLength: number;
  receivedLength: number;
  differences: Difference[];
  /** False when the copies differ too much to line up, so the differing stretch is given as one block. */
  aligned: boolean;
  /** Known changes that turn one copy into exactly the other. Empty when none does. */
  explainedBy: KnownChange[];
}

/**
 * Compares the body the sender says it sent with the body your code received.
 * Lists every byte that differs and names the known change, if any, that turns
 * one copy into the other. Nothing is hashed, so no secret is needed.
 */
export function compare(sent: Bytes, received: Bytes): Comparison {
  const result: Comparison = { same: equal(sent, received), sentLength: sent.length, receivedLength: received.length, differences: [], aligned: true, explainedBy: [] };
  if (result.same) return result;

  let start = 0;
  const shorter = Math.min(sent.length, received.length);
  while (start < shorter && sent[start] === received[start]) start++;
  let end = 0;
  while (end < shorter - start && sent[sent.length - 1 - end] === received[received.length - 1 - end]) end++;
  const a = sent.subarray(start, sent.length - end);
  const b = received.subarray(start, received.length - end);

  const marks = a.length && b.length ? align(a, b, a.length + b.length > 200_000 ? 100 : 1000) : undefined;
  if (!marks) {
    result.aligned = !(a.length && b.length);
    result.differences.push({ sentAt: start, receivedAt: start, sent: a, received: b });
  } else {
    let i = 0;
    let j = 0;
    while (i < a.length || j < b.length) {
      if (!marks.removed[i] && !marks.added[j]) {
        i++;
        j++;
        continue;
      }
      const [fromI, fromJ] = [i, j];
      while (marks.removed[i] || marks.added[j]) {
        while (marks.removed[i]) i++;
        while (marks.added[j]) j++;
      }
      result.differences.push({ sentAt: start + fromI, receivedAt: start + fromJ, sent: a.subarray(fromI, i), received: b.subarray(fromJ, j) });
    }
  }

  const look = (from: Bytes, to: Bytes, appliedTo: "received" | "sent") => {
    // Equal variants are merged, so at most one can match.
    const variant = bodyVariants(from, "received").find((v) => v.changes.length && equal(v.value, to));
    if (!variant) return;
    const ways = [{ id: variant.changes[0]!.id, change: variant.changes.map((c) => c.label).join(" and ") }, ...variant.also.map((c) => ({ id: c.id, change: c.label }))];
    for (const way of ways) {
      const advice = adviceFor(way.id, "received", SCHEMES.generic);
      result.explainedBy.push({ ...way, title: advice.title, appliedTo, fix: advice.fix });
    }
  };
  look(received, sent, "received");
  if (!result.explainedBy.length) look(sent, received, "sent");
  return result;
}

/** Shortest edit script (Myers). Gives up, returning undefined, when more than `limit` edits are needed. */
function align(a: Bytes, b: Bytes, limit: number): { removed: Uint8Array; added: Uint8Array } | undefined {
  const [n, m] = [a.length, b.length];
  const max = Math.min(n + m, limit);
  const off = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace: Int32Array[] = [];
  let reached = -1;
  outer: for (let d = 0; d <= max; d++) {
    trace.push(v.slice());
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[off + k - 1]! < v[off + k + 1]!) ? v[off + k + 1]! : v[off + k - 1]! + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      v[off + k] = x;
      if (x >= n && y >= m) {
        reached = d;
        break outer;
      }
    }
  }
  if (reached < 0) return undefined;
  const removed = new Uint8Array(n + 1);
  const added = new Uint8Array(m + 1);
  let [x, y] = [n, m];
  for (let d = reached; d > 0; d--) {
    const before = trace[d]!;
    const k = x - y;
    const fromK = k === -d || (k !== d && before[off + k - 1]! < before[off + k + 1]!) ? k + 1 : k - 1;
    const fromX = before[off + fromK]!;
    const fromY = fromX - fromK;
    while (x > fromX && y > fromY) {
      x--;
      y--;
    }
    if (x === fromX) added[fromY] = 1;
    else removed[fromX] = 1;
    [x, y] = [fromX, fromY];
  }
  return { removed, added };
}
