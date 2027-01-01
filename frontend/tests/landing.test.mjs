// Contract for the landing's motion rebuild. The page is server-rendered, so these read the HTML a
// visitor without JavaScript gets: every animated element must already show its final, true state
// there, and every figure the motion draws must be the engine's own.
// Run from frontend/: UI_BASE=http://localhost:3000 node --test tests/landing.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const BASE = process.env.UI_BASE ?? "http://localhost:3000";

async function get(path, as = "text") {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} answered ${res.status}`);
  return as === "json" ? res.json() : res.text();
}

const visible = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<style[\s\S]*?<\/style>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, " ");

const block = (html, attr) => {
  const m = html.match(new RegExp(`<(\\w+)[^>]*${attr}[\\s\\S]*?</\\1>`));
  assert.ok(m, `${attr} is rendered`);
  return m[0];
};

for (const path of ["/", "/dashboard"]) {
  test(`${path}: the wordmark stands alone, no icon beside it`, async () => {
    const html = await get(path);
    const home = [...html.matchAll(/<a[^>]*href="\/"[^>]*>([\s\S]*?)<\/a>/g)].find((m) => /Ariadne/.test(m[1]));
    assert.ok(home, "a home link carries the wordmark");
    assert.doesNotMatch(home[1], /<svg/, "no drawn mark inside the home link");
    assert.equal(visible(home[1]).trim(), "Ariadne", "the link is the word alone");
  });
}

test("/: the hero draws the engine's real blast radius for log4j-core", async () => {
  const [trace, apps, html] = await Promise.all([
    get("/api/contagion/log4j-core", "json"),
    get("/api/apps", "json"),
    get("/"),
  ]);
  const svg = block(html, "data-detonation");
  const names = new Map(apps.map((a) => [a.app_id, a.name]));
  const finding = trace.findings[0];
  for (const f of trace.findings) {
    for (const p of f.paths) {
      assert.match(svg, new RegExp(`data-chain="${p.app_id}"`), `a chain for ${p.app_id}`);
      assert.ok(svg.includes(names.get(p.app_id)), `the chain ends at ${names.get(p.app_id)}`);
      for (const label of p.labels.slice(0, -1)) {
        assert.ok(svg.includes(label.split("@")[0]), `hop ${label} is drawn`);
      }
    }
  }
  assert.ok(svg.includes(finding.library_name) && svg.includes(finding.version), "the epicenter is the vulnerable package");
  assert.match(svg, /role="img"/, "the graph is one described image");
  assert.match(svg, new RegExp(`aria-label="[^"]*${trace.apps.length} applications`), "its description names the reach");

  const exposed = html.match(/data-exposed="(\d+)"[^>]*>(\d+)</);
  assert.ok(exposed, "an exposed-applications counter");
  assert.equal(Number(exposed[1]), trace.apps.length, "counter target is the engine's reach");
  assert.equal(Number(exposed[2]), trace.apps.length, "without JavaScript the counter already reads its final value");
});

test("/: motion starts from a visible, truthful default", async () => {
  const html = await get("/");
  assert.match(html, /<main[^>]*data-armed/, "the page marks itself as armed for the intro");
  const css = readFileSync(new URL("../src/app/globals.css", import.meta.url), "utf8");
  const gate = css.match(/@media \(prefers-reduced-motion: no-preference\) and \(scripting: enabled\) \{([\s\S]*?)\n\}/);
  assert.ok(gate, "intro hiding is gated on motion allowed and scripts running");
  assert.match(gate[1], /\[data-armed\]/, "only an armed page hides intro elements");
  assert.match(gate[1], /animation:[^;]*forwards/, "a failsafe reveals them if the script never runs");
  const replay = html.match(/<button[^>]*data-replay[^>]*>/);
  assert.ok(replay, "a replay control");
  assert.match(replay[0], /type="button"/);
  assert.match(replay[0], /\shidden/, "replay stays hidden until the script can honour it");
});

test("/: how it works is a pipeline on one thread, with the engine's data in each step", async () => {
  const [trace, actions, html] = await Promise.all([
    get("/api/contagion/log4j-core", "json"),
    get("/api/remediation?limit=1", "json"),
    get("/"),
  ]);
  const section = block(html, 'id="how-it-works"');
  assert.doesNotMatch(section, /<li[^>]*class="panel p-5"/, "the four identical cards are gone");
  assert.match(section, /data-pipeline-thread/, "one thread runs through the steps");
  const stages = [...section.matchAll(/data-stage="(\w+)"/g)].map((m) => m[1]);
  assert.deepEqual(stages, ["ingest", "resolve", "match", "score"], "four steps, in order");

  const f = trace.findings[0];
  const text = visible(section);
  assert.ok(text.includes(f.purl), "ingest shows the real package URL");
  for (const label of f.paths[0].labels) assert.ok(text.includes(label.split("@")[0]), `resolve shows ${label}`);
  assert.ok(text.includes(f.cve_id), "match shows the advisory");
  assert.ok(text.includes(`CVSS ${f.cvss.toFixed(1)}`), "match shows the CVSS score");
  assert.ok(text.includes(`EPSS ${(f.epss * 100).toFixed(1)}%`), "match shows the EPSS probability");
  const fix = actions[0];
  assert.ok(text.includes(fix.from_versions[0]) && text.includes(fix.to_version), "score shows the upgrade the planner ranks first");
  assert.ok(text.includes(`${fix.apps.length} applications`), "and how many applications it clears");
});
