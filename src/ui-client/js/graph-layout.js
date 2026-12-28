const COLUMN = Object.freeze({ internal: 90, domain: 430, ip: 770 });
const NODE_WIDTH = 250;
const NODE_HEIGHT = 32;
const ROW_GAP = 15;
const TOP = 70;

function sortNodes(nodes) {
  const rank = { internal: 0, domain: 1, ip: 2 };
  return [...nodes].sort((a, b) =>
    (rank[a.type] ?? 3) - (rank[b.type] ?? 3)
    || String(a.label ?? '').localeCompare(String(b.label ?? ''))
    || String(a.id).localeCompare(String(b.id)));
}

/**
 * Deterministic three-column layout: internal host → domain → IP address.
 * Only nodes participating in at least one edge are returned; floating nodes
 * would imply an association the evidence does not prove.
 */
export function layoutGraph(nodes = [], edges = []) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const used = new Set();
  for (const edge of edges) {
    if (byId.has(edge.from)) used.add(edge.from);
    if (byId.has(edge.to)) used.add(edge.to);
  }
  const usedNodes = sortNodes(nodes.filter(node => used.has(node.id)));
  const columns = { internal: [], domain: [], ip: [] };
  for (const node of usedNodes) (columns[node.type] ?? columns.domain).push(node);
  const positions = new Map();
  let maxRows = 0;
  for (const [type, list] of Object.entries(columns)) {
    maxRows = Math.max(maxRows, list.length);
    list.forEach((node, index) => {
      positions.set(node.id, {
        x: COLUMN[type] ?? COLUMN.domain,
        y: TOP + index * (NODE_HEIGHT + ROW_GAP),
        width: NODE_WIDTH,
        height: NODE_HEIGHT
      });
    });
  }
  const width = Math.max(1080, COLUMN.ip + NODE_WIDTH + 90);
  const height = Math.max(460, TOP + maxRows * (NODE_HEIGHT + ROW_GAP) + 70);
  const laidOutNodes = usedNodes.map(node => ({ ...node, ...positions.get(node.id) }));
  const laidOutEdges = edges
    .filter(edge => positions.has(edge.from) && positions.has(edge.to))
    .map((edge, index) => {
      const from = positions.get(edge.from);
      const to = positions.get(edge.to);
      const forward = from.x <= to.x;
      const x1 = forward ? from.x + from.width : from.x;
      const x2 = forward ? to.x : to.x + to.width;
      const y1 = from.y + from.height / 2;
      const y2 = to.y + to.height / 2;
      const midX = (x1 + x2) / 2;
      const midY = (y1 + y2) / 2 + (index % 2 === 0 ? -6 : 8);
      return {
        ...edge,
        x1, y1, x2, y2,
        labelX: midX,
        labelY: midY,
        path: `M ${x1} ${y1} C ${(x1 + x2) / 2} ${y1}, ${(x1 + x2) / 2} ${y2}, ${x2} ${y2}`
      };
    });
  return {
    width,
    height,
    nodes: laidOutNodes,
    edges: laidOutEdges,
    hiddenNodeCount: nodes.length - usedNodes.length,
    hiddenEdgeCount: edges.length - laidOutEdges.length
  };
}

export { COLUMN, NODE_HEIGHT, NODE_WIDTH };
