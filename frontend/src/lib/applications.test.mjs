// Unit tests for the Applications table's sort and filter. Run: node --test src/lib/
import { test } from "node:test";
import assert from "node:assert/strict";
import { filterApps, parseSort, sortApps } from "./applications.ts";

const app = (app_id, name, business_criticality, owner, risk_score, top_finding) => ({
  app_id, name, business_criticality, owner, risk_score, top_finding,
});
const APPS = [
  app("a", "notif-service", "medium", "Platform Team", 93.4, "lib-npm-3@0.9.2"),
  app("b", "ledger-core", "critical", "Core Banking Team", 97.0, "log4j-core@2.14.1"),
  app("c", "internal-tools", "low", "IT Team", 91.1, null),
  app("d", "customer-portal", "high", "Digital Team", 96.1, "log4j-core@2.14.1"),
  app("e", "auth-service", "critical", "IAM Team", 93.3, "lib-npm-39@3.3.13"),
];
const ids = (rows) => rows.map((r) => r.app_id);

test("parseSort accepts the three tabs and defaults to risk", () => {
  assert.equal(parseSort("owner"), "owner");
  assert.equal(parseSort("criticality"), "criticality");
  assert.equal(parseSort(undefined), "risk");
  assert.equal(parseSort("drop table"), "risk");
  assert.equal(parseSort(["owner", "risk"]), "owner");
});

test("risk sorts by score, highest first", () => {
  assert.deepEqual(ids(sortApps(APPS, "risk")), ["b", "d", "a", "e", "c"]);
});

test("criticality sorts critical first, then by risk inside a tier", () => {
  assert.deepEqual(ids(sortApps(APPS, "criticality")), ["b", "e", "d", "a", "c"]);
});

test("owner sorts alphabetically", () => {
  assert.deepEqual(ids(sortApps(APPS, "owner")), ["b", "d", "e", "c", "a"]);
});

test("sorting never mutates its input", () => {
  const before = ids(APPS);
  sortApps(APPS, "owner");
  assert.deepEqual(ids(APPS), before);
});

test("filter by criticality and by a case-insensitive query over name, owner, finding and CVEs", () => {
  assert.deepEqual(ids(filterApps(APPS, { crit: "critical" })), ["b", "e"]);
  assert.deepEqual(ids(filterApps(APPS, { q: "LOG4J" })), ["b", "d"]);
  assert.deepEqual(ids(filterApps(APPS, { q: "iam" })), ["e"]);
  const cves = { c: ["CVE-2026-1001"] };
  assert.deepEqual(ids(filterApps(APPS, { q: "cve-2026-1001", cves })), ["c"]);
  assert.deepEqual(ids(filterApps(APPS, { q: "   " })), ids(APPS), "blank query keeps everything");
  assert.deepEqual(ids(filterApps(APPS, { crit: "bogus" })), ids(APPS), "unknown tier is ignored");
});
