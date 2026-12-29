import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

// The Live Feed UI on the dashboard stage, with a stand-in globe that records what it is given.
const STATIC = fileURLToPath(new URL("../static/", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "watchpost-live-"));
for (const name of ["hero-stage.js", "graph-galaxy.js"]) copyFileSync(join(STATIC, name), join(dir, name));
writeFileSync(join(dir, "package.json"), '{"type": "module"}');
writeFileSync(join(dir, "orbit.js"), "export const createOrbit = (...args) => globalThis.orbitLoad(...args);\n");

const listeners = () => ({ addEventListener() {}, removeEventListener() {} });
globalThis.window = globalThis;
globalThis.matchMedia = () => ({ matches: false, ...listeners() });
globalThis.ResizeObserver = class { observe() {} disconnect() {} };
globalThis.IntersectionObserver = class { observe() {} disconnect() {} };
globalThis.document = { hidden: false, ...listeners(),
  createElement: () => ({ getContext: () => ({ getExtension: () => null }) }) };
const { createStage } = await import(pathToFileURL(join(dir, "hero-stage.js")).href);

const japan = { city: "Japan", lat: 36.2, lon: 138.25, events: 12, ips: 2, sev: "medium" };
const arc = { city: "Emberfield", lat: 6.52, lon: 3.38, count: 4, severity: "high", incident: 7 };
const pulse = { hq: { name: "HQ, Germany", lat: 51, lon: 10 }, arcs: [arc], graph: { nodes: [], edges: [] }, latest: null };

test("live countries join the incident routes, can be selected, and leave when the feed is off", async () => {
  const drawn = [], pulses = [];
  globalThis.orbitLoad = async () => ({ data(rows, hq) { drawn.push({ rows, hq }); }, pulse(...args) { pulses.push(args); },
    highlight() {}, fit() {}, zoomBy() {}, state() {}, fly() {}, dispose() {} });
  const box = { ...listeners(), replaceChildren() {}, querySelector: () => null };
  const root = { dataset: {}, ...listeners(), querySelector: () => box, getBoundingClientRect: () => ({ width: 400, height: 300 }) };
  const stage = createStage(root);
  stage.live([japan]);  // may arrive before the investigation
  stage.data(pulse);
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(root.dataset.render, "globe");
  const last = () => drawn.at(-1);
  assert.deepEqual(last().rows.map(r => [r.city, r.live, r.events]), [["Emberfield", false, 4], ["Japan", true, 12]]);
  assert.deepEqual(last().hq, { city: "HQ, Germany", lat: 51, lon: 10 });

  stage.focus({ city: "Japan" });
  assert.equal(stage.selection().arc.live, true);
  assert.equal(stage.selection().incident, null);
  stage.data(pulse);
  assert.equal(stage.selection().city, "Japan", "a data refresh keeps the selected country");

  stage.pulse(japan);
  assert.deepEqual(pulses, [[japan, last().hq, "live"]]);

  stage.live([]);
  assert.deepEqual(last().rows.map(r => r.city), ["Emberfield"]);
  assert.equal(stage.selection().city, null);
  stage.dispose();
});
