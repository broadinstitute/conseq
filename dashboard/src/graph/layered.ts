// A small layered layout: one column per depth, each column ordered to follow its neighbours.

export interface LayoutNode {
  key: string;
  depth: number;
  h: number;
  ord: number;
}

export interface LayoutEdge {
  f: string;
  t: string;
}

export interface LayoutOptions {
  /** node width */
  w: number;
  /** gap between columns */
  gx: number;
  /** gap between nodes in a column */
  gy: number;
}

const PAD = 28;

export function layered(
  nodes: LayoutNode[],
  edges: LayoutEdge[],
  o: LayoutOptions
) {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const nb = new Map<string, string[]>(nodes.map((n) => [n.key, []]));
  for (const e of edges) {
    nb.get(e.f)?.push(e.t);
    nb.get(e.t)?.push(e.f);
  }

  const depths = [...new Set(nodes.map((n) => n.depth))].sort((a, b) => a - b);
  const colOf = new Map(depths.map((d, i) => [d, i]));
  const cols = depths.map((d) => nodes.filter((n) => n.depth === d));

  const pos = new Map<string, { x: number; y: number }>();
  const cy = new Map<string, number>();
  let maxY = 0;
  const pass = (useAll: boolean) => {
    for (const col of cols) {
      const bary = new Map<string, number>();
      for (const n of col) {
        const ys: number[] = [];
        for (const k of nb.get(n.key)!) {
          const y = cy.get(k);
          if (
            y !== undefined &&
            (useAll || colOf.get(byKey.get(k)!.depth)! < colOf.get(n.depth)!)
          )
            ys.push(y);
        }
        bary.set(
          n.key,
          ys.length ? ys.reduce((s, y) => s + y, 0) / ys.length : Infinity
        );
      }
      col.sort((a, b) => {
        const x = bary.get(a.key)!;
        const y = bary.get(b.key)!;
        return x === y ? a.ord - b.ord : x < y ? -1 : 1;
      });
      let y = PAD;
      for (const n of col) {
        pos.set(n.key, { x: PAD + colOf.get(n.depth)! * (o.w + o.gx), y });
        cy.set(n.key, y + n.h / 2);
        y += n.h + o.gy;
      }
      maxY = Math.max(maxY, y);
    }
  };
  pass(false);
  pass(true);

  const width = Math.max(
    600,
    PAD * 2 + cols.length * o.w + Math.max(0, cols.length - 1) * o.gx
  );
  const height = Math.max(600, maxY + PAD);
  return { pos, width, height };
}

/** The SVG path of an edge from the right side of one node to the left side of another. */
export function curve(
  sx: number,
  sy: number,
  tx: number,
  ty: number,
  minDx: number
) {
  const dx = Math.max(minDx, (tx - sx) / 2);
  return {
    d: `M${sx} ${sy} C${sx + dx} ${sy} ${tx - dx} ${ty} ${tx - 7} ${ty}`,
    arrow: `M${tx - 8} ${ty - 4.5} L${tx} ${ty} L${tx - 8} ${ty + 4.5} Z`,
    bar: `M${tx - 14} ${ty - 7} L${tx - 14} ${ty + 7}`,
  };
}
