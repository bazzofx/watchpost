import assert from "node:assert/strict";
import test from "node:test";
import { galaxyGroups } from "../static/graph-galaxy.js";
import { createSpaceMap } from "../static/graph-space.js";

const near = (a, b, gap = 1e-9) => assert.ok(Math.abs(a - b) < gap, `${a} is not ${b}`);

test("turning moves every node but pinned ones, and survives a new layout", () => {
  const nodes = [{ type: "incident", id: 0, ref: 1, caption: "Incident 1" },
    ...Array.from({ length: 6 }, (_, i) => ({ type: "alert", id: i + 1, ref: i + 1, caption: "Alert" }))];
  const edges = nodes.slice(1).map(a => ({ type: "membership", a, b: nodes[0] }));
  const groups = galaxyGroups(nodes, edges);
  for (const g of groups) g.shown = g.members;
  const space = createSpaceMap(groups, edges);
  space.layout(groups, 800, 600);
  const pinned = nodes[2];
  pinned.pinned = true; pinned.pinX = .25; pinned.pinY = .5;
  const hub = [nodes[0].x, nodes[0].y], before = [nodes[1].x, nodes[1].y];
  space.turn(1, 800, 600);
  const sway = Math.hypot(nodes[0].x - hub[0], nodes[0].y - hub[1]);
  assert.ok(sway > 0 && sway < 40, "a hub drifts a little with its web");
  assert.deepEqual([pinned.x, pinned.y], [200, 300]);
  assert.ok(Math.hypot(nodes[1].x - before[0], nodes[1].y - before[1]) > 1);
  const turned = [nodes[1].x, nodes[1].y];
  space.layout(groups, 800, 600);
  near(nodes[1].x, turned[0]); near(nodes[1].y, turned[1]);
});

// Enough of a 2D context to run every drawing path without a browser.
function context() {
  const gradient = { addColorStop() {} };
  const state = { canvas: { dataset: {} } };
  return new Proxy(state, {
    get: (target, name) => name in target ? target[name] :
      name === "measureText" ? text => ({ width: text.length * 6 }) :
      name.startsWith?.("create") ? () => gradient :
      name === "getTransform" ? () => ({ a: 1 }) : () => {},
    set: (target, name, value) => { target[name] = value; return true; },
  });
}

test("webs draw for no, one and many incidents, with shared and unassigned evidence", () => {
  for (const incidents of [0, 1, 6, 16]) {
    const nodes = [];
    const add = node => { const n = { ...node, id: nodes.length, label: "n" + nodes.length, caption: "n" + nodes.length }; nodes.push(n); return n; };
    const edges = [], shared = add({ type: "user" });
    for (let i = 0; i < Math.max(1, incidents); i++) {
      const root = incidents ? add({ type: "incident", ref: i + 1, severity: "high" }) : null;
      for (let j = 0; j < 3; j++) {
        const alert = add({ type: "alert", ref: i * 3 + j + 1, severity: "critical" });
        if (root) edges.push({ type: "membership", a: alert, b: root });
        edges.push({ type: "evidence", a: alert, b: shared }, { type: "evidence", a: alert, b: add({ type: "src_ip" }) });
      }
    }
    add({ type: "alert", ref: 999, severity: "low" });
    const groups = galaxyGroups(nodes, edges);
    const space = createSpaceMap(groups, edges);
    for (const g of groups) g.shown = g.members;
    for (const [width, height] of [[1250, 770], [360, 560]]) {
      space.layout(groups, width, height);
      for (const n of nodes) assert.ok(n.x >= 0 && n.x <= width && n.y >= 0 && n.y <= height, `${n.type} at ${n.x},${n.y}`);
      const ctx = context();
      const state = { active: groups, visible: nodes, links: edges, selected: null, neighborhood: new Set(),
        width, height, zoom: 1, cx: width / 2, cy: height / 2, focus: 1 };
      space.draw(ctx, state);
      space.draw(ctx, { ...state, selected: shared, neighborhood: new Set([shared]), zoom: 3, time: 5000,
        capture: { node: nodes[2], start: 4000 } });
      assert.ok(nodes.every(n => Number.isFinite(n.px) && Number.isFinite(n.py) && n.r > 0));
      assert.ok(Array.isArray(JSON.parse(ctx.canvas.dataset.labels)));
    }
  }
});
