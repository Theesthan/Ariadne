// UI contract for the category-standard console. Zero dependencies: Node's own test runner
// fetches the server-rendered HTML of every route from a running dev server and checks the
// structure the direction contract promises. Run: UI_BASE=http://localhost:3000 node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";

const BASE = process.env.UI_BASE ?? "http://localhost:3000";

const CONSOLE = [
  ["/dashboard", "Exposure"],
  ["/contagion", "Blast radius"],
  ["/reachability", "Reachability"],
  ["/remediation", "Remediation"],
  ["/report", "Report"],
  ["/apps/app-01", "Exposure"],
];

async function page(path) {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} answered ${res.status}`);
  return res.text();
}

// Visible text only: scripts, styles and tags removed.
const visible = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<style[\s\S]*?<\/style>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

for (const [path, section] of CONSOLE) {
  test(`${path}: console shell`, async () => {
    const html = await page(path);
    assert.match(html, /data-shell="console"/, "console shell marker");
    assert.match(html, /<form[^>]*role="search"[\s\S]*?name="q"/, "global search form");
    const nav = html.match(/<nav[^>]*aria-label="Sections"[\s\S]*?<\/nav>/);
    assert.ok(nav, "sidebar nav labelled Sections");
    assert.equal((nav[0].match(/<a /g) ?? []).length, 5, "five section links");
    assert.match(
      nav[0],
      new RegExp(`aria-current="page"[^>]*>[\\s\\S]*?${section}`),
      `${section} marked current`,
    );
    const text = visible(html);
    assert.match(text, /sample_data/, "data-source pill");
    assert.match(text, /Sample data \(synthetic\)/, "synthetic label");
    assert.doesNotMatch(text, /[●◕◑◔○◆▲]/, "no unicode glyphs standing in for icons");
    assert.doesNotMatch(text, /—/, "no em dashes in copy");
  });
}

test("/dashboard: KPI row links each figure to its evidence", async () => {
  const html = await page("/dashboard");
  for (const kpi of ["applications", "components", "known-exploited", "likely-exploited"]) {
    assert.match(html, new RegExp(`<a[^>]*data-kpi="${kpi}"[^>]*href="/|<a[^>]*href="/[^"]*"[^>]*data-kpi="${kpi}"`), `KPI ${kpi} is a link`);
  }
});

test("/dashboard: KEV banner, fix-first panel, severity marks drawn as SVG", async () => {
  const html = await page("/dashboard");
  assert.match(html, /data-banner="kev"[\s\S]*?log4j-core/, "KEV banner names log4j-core");
  assert.match(visible(html), /Fix this first/);
  assert.match(html, /<a[^>]*href="\/remediation"[^>]*>[\s\S]*?Open remediation/, "primary action");
  assert.match(html, /data-severity="critical"[^>]*>\s*<svg/, "severity mark is an SVG glyph");
});

test("/dashboard: sort tabs and search live in the URL", async () => {
  const byOwner = await page("/dashboard?sort=owner");
  assert.match(byOwner, /<a[^>]*aria-current="true"[^>]*>By owner/, "owner tab current");
  const found = await page("/dashboard?q=log4j");
  const rows = [...found.matchAll(/data-app-row="([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual(rows, ["app-01", "app-03", "app-06"], "search narrows the table to the log4j applications");
  assert.match(visible(found), /3 of 10 applications match/);
});

test("/: landing states the claim and proves it", async () => {
  const html = await page("/");
  const text = visible(html);
  assert.match(html, /<h1[^>]*>[\s\S]*?thread[\s\S]*?<\/h1>/i, "headline carries the thread");
  assert.match(html, /<a[^>]*href="\/dashboard"/, "Open the console");
  assert.match(html, /<a[^>]*href="\/contagion/, "Detonate a CVE");
  assert.match(html, /data-metric-strip/, "staged metric strip");
  assert.match(text, /Sample data \(synthetic\)/);
  assert.doesNotMatch(text, /—/, "no em dashes in copy");
});
