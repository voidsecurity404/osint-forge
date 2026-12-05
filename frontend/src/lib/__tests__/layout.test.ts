import { describe, expect, it } from "vitest";
import { computeLayout, nodeBox, removeOverlaps, ringLayout, type LNode } from "../layoutCore";

const node = (id: string, size = 16, label = id): LNode => ({ id, size, ...nodeBox(size, label) });

/** Count overlapping rectangle pairs (label hangs below the circle). */
function overlaps(nodes: LNode[], pos: Record<string, { x: number; y: number }>): number {
  let n = 0;
  for (let i = 0; i < nodes.length; i++)
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i], b = nodes[j];
      const pa = pos[a.id], pb = pos[b.id];
      const ox = (a.w + b.w) / 2 - Math.abs(pa.x - pb.x);
      const ay = pa.y - a.size / 2 + a.h / 2, by = pb.y - b.size / 2 + b.h / 2;
      const oy = (a.h + b.h) / 2 - Math.abs(ay - by);
      if (ox > 0.5 && oy > 0.5) n++;
    }
  return n;
}

describe("nodeBox", () => {
  it("is at least as wide as the circle and caps long labels", () => {
    expect(nodeBox(36, "").w).toBe(36);
    expect(nodeBox(16, "x".repeat(500)).w).toBe(144);
    expect(nodeBox(16, "a").h).toBe(16 + 17);
  });
});

describe("ringLayout", () => {
  it("places every leaf at a distinct offset outside the parent", () => {
    const parent = node("p", 36, "parent.example.com");
    const leaves = Array.from({ length: 40 }, (_, i) => node(`cve:${i}`, 16, `CVE-2024-${1000 + i}`));
    const ring = ringLayout(parent, leaves);
    expect(ring.offsets.size).toBe(40);
    const keys = new Set([...ring.offsets.values()].map((o) => `${o.x.toFixed(1)},${o.y.toFixed(1)}`));
    expect(keys.size).toBe(40);
    for (const o of ring.offsets.values()) expect(Math.hypot(o.x, o.y)).toBeGreaterThan(parent.w / 2);
    expect(ring.radius).toBeGreaterThan(parent.w / 2);
  });
});

describe("removeOverlaps", () => {
  it("separates boxes stacked on the same point", () => {
    const items = Array.from({ length: 20 }, () => ({ x: 0, y: 0, w: 60, h: 33, size: 16 }));
    const left = removeOverlaps(items, 6, 200);
    expect(left).toBe(0);
  });
});

describe("computeLayout", () => {
  it("returns nothing for an empty graph", () => {
    expect(computeLayout({ nodes: [], edges: [], randomize: true })).toEqual({});
  });

  it("positions every node of a star-of-stars graph without overlaps", () => {
    const nodes: LNode[] = [node("domain:example.com", 50, "example.com")];
    const edges = [];
    for (let h = 0; h < 6; h++) {
      const host = `sub:${h}`;
      nodes.push(node(host, 26, `h${h}.example.com`));
      edges.push({ s: "domain:example.com", t: host });
      for (let l = 0; l < 8; l++) {
        const leaf = `url:${h}:${l}`;
        nodes.push(node(leaf, 16, `/path/${l}`));
        edges.push({ s: host, t: leaf, short: true });
      }
    }
    const pos = computeLayout({ nodes, edges, randomize: true }, { quality: "draft" });
    expect(Object.keys(pos).length).toBe(nodes.length);
    for (const p of Object.values(pos)) {
      expect(Number.isFinite(p.x) && Number.isFinite(p.y)).toBe(true);
    }
    expect(overlaps(nodes, pos)).toBe(0);
  });
});
