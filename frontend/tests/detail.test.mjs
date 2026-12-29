// Contract for the report and the application detail routes, and the landing's proof. Zero
// dependencies: Node's own test runner reads the server-rendered HTML from a running dev server
// and the engine's own answers through the same origin, so every figure is checked against the
// source it claims to come from.
// Run from frontend/: UI_BASE=http://localhost:3000 node --test tests/detail.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";

const BASE = process.env.UI_BASE ?? "http://localhost:3000";

async function page(path) {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} answered ${res.status}`);
  return res.text();
}

async function engine(path) {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} answered ${res.status}`);
  return res.json();
}

// Visible text only: scripts, styles and tags removed, the few entities React emits decoded.
const visible = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<style[\s\S]*?<\/style>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, " ");

const headings = (html) => [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/g)].map((m) => visible(m[1]).trim());

function craftFloor(html, path) {
  const text = visible(html);
  assert.doesNotMatch(html, /#ffffff/i, `${path}: no hex white overlays in classes or inline styles`);
  assert.doesNotMatch(html, /bg-\[#0b0f1acc\]/, `${path}: the old Topbar is gone`);
  assert.doesNotMatch(html, /text-\[var\(--accent\)\]/, `${path}: links use the accent text token`);
  assert.doesNotMatch(text, /—/, `${path}: no em dashes in copy`);
  assert.doesNotMatch(text, /[●◕◑◔○◆▲→]/, `${path}: no unicode glyphs standing in for icons`);
}

test("/report: page header, document panels, craft floor", async () => {
  const html = await page("/report");
  assert.deepEqual(headings(html), ["Report"], "one h1, from the PageHeader");
  const report = await engine("/api/report");
  const text = visible(html);
  assert.match(text, new RegExp(`run ${report.run_id}`, "i"), "names the run it was built from");
  for (const c of report.controls) assert.ok(text.includes(c.ref), `control ${c.ref} listed`);
  assert.match(html, /<table[\s\S]*?Reportable within 24 hours|Reportable within 24 hours[\s\S]*?<table/, "reportable findings are a table");
  assert.match(html, /<a[^>]*href="\/api\/report"/, "the evidence can be exported");
  craftFloor(html, "/report");
});

test("/apps/app-01: header names the application, findings in the table idiom", async () => {
  const [apps, html] = await Promise.all([engine("/api/apps"), page("/apps/app-01")]);
  const app = apps.find((a) => a.app_id === "app-01");
  assert.ok(app, "engine knows app-01");
  assert.deepEqual(headings(html), [app.name], "h1 is the application's name from /api/apps");

  const text = visible(html);
  assert.ok(text.includes(app.owner), "owner in the scope line");
  assert.match(html, new RegExp(`data-severity="${app.business_criticality}"`), "criticality drawn as a SeverityMark");
  assert.match(html, /<a[^>]*href="\/dashboard#applications"[^>]*>[\s\S]*?Back to applications/, "back link to the table");

  const rows = [...html.matchAll(/<tr[\s\S]*?<\/tr>/g)].map((m) => m[0]);
  const log4j = rows.find((r) => /log4j-core/.test(visible(r)) && /2\.14\.1/.test(visible(r)));
  assert.ok(log4j, "log4j-core 2.14.1 has a row");
  assert.match(visible(log4j), /KEV/, "with its KEV tag");
  assert.match(visible(log4j), /CVE-2021-44228/, "and its advisory");
  assert.match(log4j, /data-severity="critical"/, "severity as glyph and word");
  assert.match(log4j, /class="[^"]*ident[^"]*"[^>]*>\s*log4j-core/, "package name set in mono");
  craftFloor(html, "/apps/app-01");
});

test("/apps/does-not-exist: the not-found state, not a crash", async () => {
  const html = await page("/apps/does-not-exist");
  assert.match(visible(html), /No application with that id/, "says what went wrong");
  assert.match(html, /<a[^>]*href="\/dashboard#applications"/, "and where to go instead");
  craftFloor(html, "/apps/does-not-exist");
});

test("/: landing figures and thread come from the engine", async () => {
  const [summary, trace, html] = await Promise.all([
    engine("/api/summary"),
    engine("/api/contagion/log4j-core"),
    page("/"),
  ]);
  const strip = html.match(/<[^>]*data-metric-strip[\s\S]*?<\/dl>/);
  assert.ok(strip, "metric strip is a definition list");
  // Each figure sits beside a label named after the summary field it reads.
  const figures = visible(strip[0]);
  for (const [label, n] of [
    ["Components scanned", summary.dependencies],
    ["Transitive findings", summary.transitive],
    ["Applications analysed", summary.apps],
    ["Known exploited findings", summary.kev],
  ]) {
    assert.match(figures, new RegExp(`${label}\\s*${n}\\b`), `strip shows ${label} ${n}`);
  }
  assert.match(figures, /Sample data \(synthetic\)/, "strip labelled synthetic");
  const path = trace.findings.find((f) => f.paths?.length)?.paths[0];
  assert.ok(path, "engine has a path for log4j-core");
  const text = visible(html);
  for (const label of path.labels) {
    const [name, version] = label.split("@");
    assert.ok(text.includes(name) && text.includes(version), `thread shows ${label}`);
  }
  assert.match(html, /<nav[\s\S]*?href="\/dashboard"[\s\S]*?href="#how-it-works"|<nav[\s\S]*?href="#how-it-works"[\s\S]*?href="\/dashboard"/, "slim nav: Console and How it works");
  assert.match(html, /id="how-it-works"/, "how it works section");
  assert.match(html, /<a[^>]*href="\/contagion\?target=log4j-core"/, "Detonate a CVE opens the demo target");
  assert.match(text, /KEV/, "the trace carries the KEV tag");
  craftFloor(html, "/");
});
