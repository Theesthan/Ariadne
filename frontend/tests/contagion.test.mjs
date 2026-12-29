// Blast radius route contract. Zero dependencies: Node's own test runner fetches the
// server-rendered HTML from a running dev server and checks it against the engine's own answers,
// so no expected number is written down here. Run from frontend/:
//   UI_BASE=http://localhost:3000 node --test tests/contagion.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";

const BASE = process.env.UI_BASE ?? "http://localhost:3000";
const API = process.env.API_BASE ?? "http://127.0.0.1:8000";

async function page(path) {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} answered ${res.status}`);
  return res.text();
}

async function api(path) {
  const res = await fetch(API + path);
  assert.equal(res.status, 200, `engine ${path} answered ${res.status}`);
  return res.json();
}

// Visible text only: scripts, styles and tags removed.
const visible = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<style[\s\S]*?<\/style>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

const mainOf = (html) => {
  const m = html.match(/<main[\s\S]*<\/main>/);
  assert.ok(m, "page has a <main>");
  return m[0];
};

/** What the engine says the walk must contain: one step for the component, one per hop, one for the apps. */
async function expectedWalk(target) {
  const detail = await api(`/api/contagion/${encodeURIComponent(target)}`);
  const traced = detail.findings.filter((f) => f.paths?.length);
  const maxDepth = Math.max(...traced.map((f) => f.paths[0].labels.length - 1));
  return {
    steps: maxDepth + 2,
    apps: new Set(traced.map((f) => f.app_id)).size,
    untraced: detail.findings.length - traced.length,
  };
}

test("/contagion?target=lib-npm-27: one page header, the target selected", async () => {
  const html = await page("/contagion?target=lib-npm-27");
  const h1s = html.match(/<h1[\s>]/g) ?? [];
  assert.equal(h1s.length, 1, "exactly one h1 (no Topbar title beside the PageHeader)");
  assert.match(html, /<h1[^>]*>Blast radius<\/h1>/, "PageHeader h1 reads Blast radius");
  assert.doesNotMatch(html, /sticky top-0 z-20/, "no sticky Topbar header");
  assert.equal(
    (html.match(/aria-label="Sections, compact"/g) ?? []).length,
    1,
    "the compact nav renders once (the Topbar used to add a second)",
  );
  assert.match(html, /<h2[^>]*>lib-npm-27<\/h2>/, "panel heading names the selected target");
  assert.match(
    html,
    /<button[^>]*aria-current="true"[^>]*>[\s\S]{0,400}?lib-npm-27/,
    "the selected row in the list is marked current",
  );
});

test("/contagion?target=lib-npm-27: the guided walk renders on the server from the engine's paths", async () => {
  const html = await page("/contagion?target=lib-npm-27");
  const walk = await expectedWalk("lib-npm-27");
  const text = visible(html);
  assert.match(text, new RegExp(`Step 1 of ${walk.steps}\\b`), `stepper reads Step 1 of ${walk.steps}`);
  assert.match(html, /<button[^>]*>\s*Back\s*<\/button>/, "Back button");
  assert.match(html, /<button[^>]*>\s*Next\s*<\/button>/, "Next button");
  assert.match(text, /Step 1 of \d+ [^.]*lib-npm-27/, "step 1 caption names the component");
  const appNodes = html.match(/data-node-kind="app"/g) ?? [];
  assert.equal(appNodes.length, walk.apps, "one application node per application a resolved path reaches");
});

test("/contagion?target=lib-npm-27: edges are graded by evidence, untraced findings disclosed", async () => {
  const html = await page("/contagion?target=lib-npm-27");
  const walk = await expectedWalk("lib-npm-27");
  const text = visible(html);
  assert.match(text, /Solid: dependency edge resolved from the SBOM/, "edge legend states the one grade the data proves");
  assert.doesNotMatch(html, /stroke-dasharray/, "no dashed 'possible' grade without a field to support it");
  if (walk.untraced > 0) assert.match(text, /no resolved path/i, "findings without a path are named, not drawn");
});

test("/contagion: falls back to the engine's top-ranked target", async () => {
  const [top] = await api("/api/contagion?limit=1");
  const plain = await page("/contagion");
  assert.match(plain, new RegExp(`<h2[^>]*>${top.target}</h2>`), "no target: the top-ranked one");
  const unknown = await page("/contagion?target=no-such-component");
  assert.match(unknown, new RegExp(`<h2[^>]*>${top.target}</h2>`), "unknown target: the top-ranked one");
  assert.match(visible(unknown), /no-such-component/, "says which name was not found");
});

test("/contagion: craft floor", async () => {
  for (const path of ["/contagion", "/contagion?target=lib-npm-27", "/contagion?target=log4j-core"]) {
    const html = await page(path);
    const text = visible(html);
    assert.doesNotMatch(text, /[●◕◑◔○◆▲→✓]/, `${path}: no unicode glyphs standing in for icons`);
    assert.doesNotMatch(text, /\u2014/, `${path}: no em dashes in copy`);
    const main = mainOf(html);
    assert.doesNotMatch(main, /\[#[0-9a-fA-F]{3,8}/, `${path}: no hex colours in classes`);
    assert.doesNotMatch(main, /style="[^"]*#[0-9a-fA-F]{3,8}/, `${path}: no hex colours inline`);
  }
});
