// Evidence pages: Reachability and Remediation. Zero dependencies, same idiom as ui.test.mjs:
// Node's own runner fetches the server-rendered HTML from a running dev server and checks what
// the direction contract promises, with expected figures read from the engine API rather than
// typed in here.
// Run from frontend/: UI_BASE=http://localhost:3000 node --test tests/evidence.test.mjs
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

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// The page's own content, without the shell the layout provides.
const mainOf = (html) => {
  const m = html.match(/<main[\s\S]*<\/main>/);
  assert.ok(m, "page renders a <main>");
  return m[0];
};

// PageHeader: a header whose title h1 is followed directly by the scope line.
const pageHeader = (html) => {
  const m = html.match(/<header[^>]*>\s*<h1[^>]*>([^<]*)<\/h1>\s*<p[^>]*>([^<]*)<\/p>/);
  return m ? { title: m[1], scope: m[2] } : null;
};

const GLYPHS = /[●◕◑◐◔○◆▲→✓]/;

for (const [path, title] of [
  ["/reachability", "Reachability"],
  ["/remediation", "Remediation"],
]) {
  test(`${path}: PageHeader with a scope line, not the old Topbar`, async () => {
    const html = await page(path);
    const header = pageHeader(html);
    assert.ok(header, "PageHeader: h1 followed by its scope line");
    assert.equal(header.title, title);
    assert.ok(header.scope.trim().length > 0, "scope line has words");
    assert.equal((html.match(/<h1[\s>]/g) ?? []).length, 1, "exactly one h1");
    assert.doesNotMatch(html, /Checking engine/, "old Topbar health pill is gone");
    assert.doesNotMatch(html, /sticky top-0 z-20/, "old Topbar bar is gone");
  });

  test(`${path}: tokens only, no glyph characters, no em dashes`, async () => {
    const main = mainOf(await page(path));
    const text = visible(main);
    assert.doesNotMatch(text, GLYPHS, "no unicode glyphs standing in for icons");
    assert.doesNotMatch(text, /—/, "no em dashes in copy");
    assert.doesNotMatch(main, /(?:class|style)="[^"]*#[0-9a-fA-F]{3,8}/, "no hardcoded hex colours");
  });
}

test("/reachability: legend says in words what solid and dashed mean", async () => {
  const text = visible(mainOf(await page("/reachability")));
  assert.match(text, /Solid line[^.]*resolved/i, "solid = a call the analyser resolved");
  assert.match(text, /Dashed line[^.]*(possible|unresolved)/i, "dashed = possible or unresolved");
});

test("/reachability: every call edge is an SVG line, dashed exactly when not resolved", async () => {
  const main = mainOf(await page("/reachability"));
  const edges = [...main.matchAll(/<line[^>]*data-certainty="([a-z]+)"[^>]*>/g)];
  assert.ok(edges.length > 0, "call edges drawn as SVG lines");
  for (const [tag, certainty] of edges) {
    assert.equal(/stroke-dasharray/.test(tag), certainty !== "resolved", `${certainty} edge: ${tag}`);
  }
});

test("/reachability: each verdict from the engine, as a drawn mark plus its word", async () => {
  const main = mainOf(await page("/reachability"));
  const sources = await api("/api/reachability/sources");
  assert.ok(sources.length > 0, "engine has bound sources");
  const LABEL = {
    REACHABLE: "Reachable",
    POTENTIALLY_REACHABLE: "Potentially reachable",
    NOT_OBSERVED: "Not observed",
    UNKNOWN: "Unknown",
  };
  for (const s of sources) {
    const q = new URLSearchParams({ app_id: s.app_id, cve_id: s.advisories[0] ?? "" });
    const trace = await api(`/api/reachability?${q}`);
    const row = main.match(new RegExp(`<tr[^>]*data-trace="${esc(s.app_id)}"[^>]*>[\\s\\S]*?</tr>`));
    assert.ok(row, `verdict row for ${s.app_id}`);
    assert.match(row[0], new RegExp(`data-verdict="${trace.status}"`), `${s.app_id} is ${trace.status}`);
    assert.match(row[0], /data-verdict="[A-Z_]+"[^>]*>\s*<svg/, `${s.app_id} verdict mark is drawn`);
    assert.match(visible(row[0]), new RegExp(LABEL[trace.status]), `${s.app_id} verdict word`);
  }
});

test("/remediation: top action from the engine, written from its fields", async () => {
  const [top] = await api("/api/remediation?limit=1");
  assert.equal(top.library, "log4j-core", "fixture: log4j-core is the first move");
  assert.ok(top.to_version, "the top action has a fixed version");
  const main = mainOf(await page("/remediation"));
  const text = visible(main);
  const move = `${esc(top.library)} from ${esc(top.from_versions[0])} to ${esc(top.to_version)}`;
  assert.match(text, new RegExp(move), "from X to Y, not the arrow");

  const featured = main.match(/data-top-action[\s\S]*?<\/section>/);
  assert.ok(featured, "the top action is featured");
  const points = String(Math.round(Math.abs(top.delta_risk)));
  assert.match(visible(featured[0]), new RegExp(move));
  assert.match(visible(featured[0]), new RegExp(`\\b${points}\\b[^.]*risk points`), "its risk points");

  const first = main.match(/<tr[^>]*data-rank="1"[^>]*>[\s\S]*?<\/tr>/);
  assert.ok(first, "queue row ranked 1");
  assert.match(visible(first[0]), new RegExp(move));
  assert.match(visible(first[0]), new RegExp(`\\b${points}\\b`));
});
