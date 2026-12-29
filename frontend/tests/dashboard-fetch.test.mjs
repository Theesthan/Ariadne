// The dashboard reads every finding in one request, not one request per application (N+1).
// A source check: the page renders on the server, so its engine calls are not visible to the
// browser. tests/ui.test.mjs still proves the rendered distributions and search terms.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const page = readFileSync(new URL("../src/app/(console)/dashboard/page.tsx", import.meta.url), "utf8");

test("dashboard reads all findings from the bulk route", () => {
  assert.match(page, /load<Finding\[\]>\(\s*["'`]\/api\/findings["'`]/);
});

test("dashboard makes no per-application findings request", () => {
  assert.doesNotMatch(page, /\/api\/apps\/\$\{[^}]+\}\/findings/);
});
