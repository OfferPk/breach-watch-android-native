// Breach Watch backend tests (v3.0). Zero-dependency node:test.
// Run: node --test backend/monitor.test.mjs
// Fixtures are pattern-fake (Example Co) — never real customer or
// victim data. Case numbers reference v30-blueprint.md hissa 1-4;
// feed-quality Q-cases covered by the same gate are named where
// they overlap, counted once, never as a double pass.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  rssExcludeTitle, isRssNonBreach, rssDataTypeLabels, rssSummary,
  titleJurisdiction, noticeKey, incidentKey, dedupRecords,
  canonicalDataTypes, normalizeRecord, refreshStoredRecords,
  keywordMatches, hibpSeverity, hibpTier, cisaRansomwareKnown,
  repairHibpRecord, repairCisaRecord, cisaFieldsFromCatalog,
  validIsoDate, trimCatalogText, feedQuality,
  cleanSectorValue, sectorFromSummary,
} from "./monitor.js";
import { validateFeed } from "./validate-feed.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const rec = (over = {}) => ({
  id: "fake000000000001",
  source: "Texas Attorney General",
  title: "Example Co",
  summary: "Official Texas AG breach filing BR-0000001.",
  severity: "MEDIUM",
  country: "US",
  us_state: "TX",
  data_types: ["Names"],
  affected_count: 100,
  url: "https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage#BR-0000001",
  published_at: "2026-12-01T00:00:00.000Z",
  exact_source_link: true,
  incident_key: "example-co",
  ...over,
});

// ---- Hissa 1: RSS non-breach exclude + invented labels ----
test("1.1 settlement headline excluded", () => {
  assert.equal(rssExcludeTitle(
    "HHS OCR Settles Ransomware Investigation of Example Clinic"), true);
});
test("1.2 indictment headline excluded", () => {
  assert.equal(rssExcludeTitle(
    "Exampleland Indicted Two Nationals in Ransomware Investigation"), true);
});
test("1.3 policy proposal excluded", () => {
  assert.equal(rssExcludeTitle(
    "Example City Proposes 48-Hour Mandatory Data Breach Reporting"), true);
});
test("1.4 exploitation research excluded", () => {
  assert.equal(rssExcludeTitle(
    "ExampleIIS exploitation: From reconnaissance to ransomware"), true);
});
test("1.5 new law excluded", () => {
  assert.equal(rssExcludeTitle(
    "New data breach notification law signed"), true);
});
test("1.6 threat landscape research report excluded (deliberate strictness)", () => {
  assert.equal(rssExcludeTitle(
    "Ransomware threat landscape: research report"), true);
});
test("1.7 real breach headline included", () => {
  assert.equal(rssExcludeTitle(
    "Example Co confirms data breach exposing customer records"), false);
});
test("1.8 settlement + new leak still excluded (gray decision)", () => {
  assert.equal(rssExcludeTitle(
    "Example Co settles lawsuit as new leak exposes records"), true);
});
test("1.9 stored BleepingComputer settlement removed (Q23)", () => {
  assert.equal(isRssNonBreach(rec({
    source: "BleepingComputer",
    title: "Example Co settles data breach lawsuit",
  })), true);
});
test("1.10 stored DataBreaches indictment removed, real breach kept", () => {
  assert.equal(isRssNonBreach(rec({
    source: "DataBreaches.net", title: "Two indicted over Example breach",
  })), true);
  assert.equal(isRssNonBreach(rec({
    source: "DataBreaches.net",
    title: "Example Co confirms data breach",
  })), false);
});
test("1.11 ransomware headline alone invents no label", () => {
  assert.deepEqual(rssDataTypeLabels(
    "Ransomware gang claims Example Co data breach, records exposed"), []);
});
test("1.12 explicit card + SSN phrase labels", () => {
  assert.deepEqual(rssDataTypeLabels(
    "credit card numbers and social security numbers were exposed"),
    ["Payment Card / Financial", "SSN / Identity"]);
});
test("1.13 names/email only with leak context", () => {
  assert.deepEqual(rssDataTypeLabels(
    "names and email addresses were leaked"),
    ["Names", "Email Addresses"]);
  assert.deepEqual(rssDataTypeLabels(
    "customers can update email addresses in settings"), []);
});
test("1.14 U.S. in title states country US, state unstated", () => {
  assert.deepEqual(titleJurisdiction(
    "U.S. Justice Department confirms cyberattack"),
    { country: "US", us_state: "" });
});
test("1.15 Canadian province states CA", () => {
  assert.deepEqual(titleJurisdiction(
    "Alberta health authority breach"),
    { country: "CA", us_state: "" });
});
test("1.16 prose adjective never guessed", () => {
  assert.equal(titleJurisdiction("Spanish airline confirms data breach"), null);
});
test("1.17 long summary trims whole-word, drops [...]", () => {
  const out = rssSummary("word ".repeat(80) + "[...]");
  assert.ok(out.length <= 221, out.length);
  assert.ok(!out.includes("[...]"));
  assert.ok(out.endsWith("word…"), out.slice(-20));
});
test("1.18 short summary unchanged; sentence boundary kept", () => {
  const short = "Example Co confirmed a breach on Monday.";
  assert.equal(rssSummary(short), short);
  const long = "A".repeat(190) + ". " + "B".repeat(60);
  const out = rssSummary(long);
  assert.ok(out.endsWith(".") && !out.endsWith("…"));
});
test("1.19 follow-up word in description only: included", () => {
  assert.equal(rssExcludeTitle(
    "Example Co confirms data breach exposing records"), false);
});
test("1.20 official filing title with Settlement never removed", () => {
  assert.equal(isRssNonBreach(rec({
    source: "Texas Attorney General",
    title: "Example Settlement Services, Inc.",
  })), false);
});

// ---- Hissa 2: noticeKey + incident_key + dedup/refresh ----
test("2.1 TX BR from url hash", () => {
  assert.equal(noticeKey(rec()), "tx:BR-0000001");
});
test("2.2 TX BR from summary on listing url", () => {
  assert.equal(noticeKey(rec({
    url: "https://www.texasattorneygeneral.gov/consumer-protection/data-breach-reporting",
  })), "tx:BR-0000001");
});
test("2.3 CA notice path key", () => {
  assert.equal(noticeKey(rec({
    source: "California Attorney General",
    url: "https://oag.ca.gov/ecrime/databreach/reports/sb24-000001",
  })), "ca:/ecrime/databreach/reports/sb24-000001");
});
test("2.4 HIBP anchor key", () => {
  assert.equal(noticeKey(rec({
    source: "Have I Been Pwned",
    url: "https://haveibeenpwned.com/PwnedWebsites#ExampleCo",
  })), "hibp:ExampleCo");
});
test("2.5 CISA CVE key", () => {
  assert.equal(noticeKey(rec({
    source: "CISA KEV", title: "Example Product — CVE-2026-12345",
    url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  })), "cisa:CVE-2026-12345");
});
test("2.6 HHS key needs submission date", () => {
  const hhs = rec({
    source: "HHS OCR HIPAA Breach Portal", title: "Example Clinic",
    us_state: "CA",
    summary: "Official filing. Breach submission date: 11/18/2026.",
    url: "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf",
  });
  assert.equal(noticeKey(hhs), "hhs:example-clinic|CA|11/18/2026");
  assert.equal(noticeKey({ ...hhs, summary: "Official filing." }), "");
});
test("2.7 RSS article url key", () => {
  assert.equal(noticeKey(rec({
    source: "BleepingComputer",
    url: "https://www.bleepingcomputer.com/news/security/example-breach/",
  })), "rss:https://www.bleepingcomputer.com/news/security/example-breach/");
});
test("2.8 ransomware victim|group; no group = no key", () => {
  assert.equal(noticeKey(rec({
    source: "Ransomware.live", title: "Example Co — LockBit",
  })), "rw:example-co|lockbit");
  assert.equal(noticeKey(rec({
    source: "Ransomware.live", title: "Example Co",
  })), "");
});
test("2.9 unknown source has no notice key", () => {
  assert.equal(noticeKey(rec({ source: "Example Wire" })), "");
});
test("2.10 TX date correction refreshes, stored id kept", () => {
  const stored = rec({ affected_count: 100 });
  const fetched = rec({
    id: "fake000000000099", affected_count: 250,
    published_at: "2026-12-05T00:00:00.000Z",
  });
  const { records, refreshed } = refreshStoredRecords([stored], [fetched]);
  assert.equal(records[0].id, stored.id);
  assert.equal(records[0].affected_count, 250);
  assert.equal(records[0].published_at, fetched.published_at);
  assert.equal(refreshed, 1);
});
test("2.11 zero fetched count never erases known count", () => {
  const stored = rec({ affected_count: 50000 });
  const fetched = rec({ id: "fake000000000099", affected_count: 0 });
  const { records } = refreshStoredRecords([stored], [fetched]);
  assert.equal(records[0].affected_count, 50000);
  assert.equal(records[0].id, stored.id);
});
test("2.12 title-less fetched record ignored", () => {
  const stored = rec();
  const fetched = rec({ id: "fake000000000099", title: "" });
  const { records } = refreshStoredRecords([stored], [fetched]);
  assert.equal(records[0].title, stored.title);
});
test("2.13 same title, different BR/date: both kept (supplemental)", () => {
  const a = rec();
  const b = rec({
    id: "fake000000000002",
    url: "https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage#BR-0000002",
    summary: "Official Texas AG breach filing BR-0000002.",
    published_at: "2026-12-10T00:00:00.000Z",
  });
  const { records, duplicatesRemoved } = dedupRecords([a, b]);
  assert.equal(records.length, 2);
  assert.equal(duplicatesRemoved, 0);
});
test("2.14 same title+source+date, no notice key: one kept (newest)", () => {
  const a = rec({ source: "Example Wire", url: "https://example.com/a" });
  const b = rec({
    id: "fake000000000002", source: "Example Wire",
    url: "https://example.com/b",
  });
  const { records, duplicatesRemoved } = dedupRecords([a, b]);
  assert.equal(records.length, 1);
  assert.equal(duplicatesRemoved, 1);
});
test("2.15 same notice identity twice: one kept (Q21)", () => {
  const a = rec();
  const b = rec({
    id: "fake000000000002",
    published_at: "2026-12-05T00:00:00.000Z",
  });
  const { records, duplicatesRemoved } = dedupRecords([b, a]);
  assert.equal(records.length, 1);
  assert.equal(records[0].id, b.id); // newest wins
  assert.equal(duplicatesRemoved, 1);
});
test("2.16 TX+CA pair shares one incident_key, both notices kept", () => {
  const tx = rec({ title: "Example Claims Services, Inc." });
  const ca = rec({
    id: "fake000000000002", source: "California Attorney General",
    title: "Example Claims Services, Inc.", us_state: "CA",
    url: "https://oag.ca.gov/ecrime/databreach/reports/sb24-000001",
  });
  assert.equal(incidentKey(tx), incidentKey(ca));
  assert.equal(dedupRecords([tx, ca]).records.length, 2);
});
test("2.17 legal suffixes and HIBP account suffix slug away", () => {
  assert.equal(incidentKey(rec({ title: "Acme, Inc." })), "acme");
  assert.equal(incidentKey(rec({ title: "ACME LLC" })), "acme");
  assert.equal(incidentKey(rec({
    source: "Have I Been Pwned", title: "Acme (1,000,000 accounts)",
  })), "acme");
});
test("2.18 RSS/CISA incident_key empty; ransomware victim only", () => {
  assert.equal(incidentKey(rec({ source: "BleepingComputer" })), "");
  assert.equal(incidentKey(rec({ source: "CISA KEV" })), "");
  assert.equal(incidentKey(rec({
    source: "Ransomware.live", title: "Example Co — LockBit",
  })), "example-co");
});
test("2.19 HHS count correction refreshes under same date", () => {
  const stored = rec({
    source: "HHS OCR HIPAA Breach Portal", title: "Example Clinic",
    us_state: "CA", affected_count: 850,
    summary: "Official filing. Breach submission date: 11/18/2026.",
    url: "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf",
  });
  const fetched = { ...stored, id: "fake000000000099", affected_count: 1200 };
  const { records } = refreshStoredRecords([stored], [fetched]);
  assert.equal(records[0].id, stored.id);
  assert.equal(records[0].affected_count, 1200);
});
test("2.20 two stored same notice key dedup to one, no crash", () => {
  const { records, duplicatesRemoved } = dedupRecords([rec(), rec()]);
  assert.equal(records.length, 1);
  assert.equal(duplicatesRemoved, 1);
});

// ---- Hissa 3: canonical taxonomy (backend cases) ----
test("3.1 contact classes canonicalise", () => {
  assert.deepEqual(canonicalDataTypes(
    ["Email addresses", "Phone numbers", "Physical addresses",
     "Dates of birth"]),
    ["Email Addresses", "Phone Numbers", "Addresses", "Date of Birth"]);
});
test("3.2 passwords+usernames collapse to Credentials", () => {
  assert.deepEqual(canonicalDataTypes(["Passwords", "Usernames"]),
    ["Credentials"]);
});
test("3.3 credit cards canonicalise", () => {
  assert.deepEqual(canonicalDataTypes(["Credit cards"]),
    ["Payment Card / Financial"]);
});
test("3.4 social security numbers canonicalise", () => {
  assert.deepEqual(canonicalDataTypes(["Social security numbers"]),
    ["SSN / Identity"]);
});
test("3.5 government ID classes collapse", () => {
  assert.deepEqual(canonicalDataTypes(
    ["Driver's licenses", "Passport numbers", "Government issued IDs"]),
    ["Driver's License / Government ID"]);
});
test("3.6 medical records canonicalise", () => {
  assert.deepEqual(canonicalDataTypes(["Medical records"]),
    ["Medical / HIPAA"]);
});
test("3.7 names + other", () => {
  assert.deepEqual(canonicalDataTypes(["Names", "Other"]),
    ["Names", "Other personal information"]);
});
test("3.8 partial credit card data passes through exact", () => {
  assert.deepEqual(canonicalDataTypes(["Partial credit card data"]),
    ["Partial credit card data"]);
});
test("3.9 health insurance information is not Medical/HIPAA", () => {
  assert.deepEqual(canonicalDataTypes(["Health insurance information"]),
    ["Health insurance information"]);
});
test("3.10 invented labels dropped, real kept (Q22)", () => {
  assert.deepEqual(canonicalDataTypes(
    ["Ransomware", "Data Breach Report", "Exposed Data Report", "Names"]),
    ["Names"]);
});
test("3.11 unknown real classes pass through", () => {
  assert.deepEqual(canonicalDataTypes(["Appointments", "Support tickets"]),
    ["Appointments", "Support tickets"]);
});
test("3.12 canonical set is idempotent", () => {
  const set = ["Payment Card / Financial", "SSN / Identity",
    "Driver's License / Government ID", "Medical / HIPAA",
    "Credentials", "Date of Birth", "Addresses", "Phone Numbers",
    "Email Addresses", "Names", "Other personal information",
    "Vulnerability (CISA KEV)", "Partial credit card data",
    "Health insurance information"];
  assert.deepEqual(canonicalDataTypes(set), set);
  assert.deepEqual(canonicalDataTypes(canonicalDataTypes(set)), set);
});
test("3.13 HIBP repair path canonicalises data_types, summary raw", () => {
  const byName = new Map([["ExampleCo", {
    verified: true, fabricated: false, retired: false,
    spamList: false, kind: "breach", pwnCount: 5000,
    dataClasses: ["Email addresses", "Passwords"],
    title: "Example Co", breachDate: "2026-01-01",
  }]]);
  const repaired = repairHibpRecord(rec({
    source: "Have I Been Pwned",
    url: "https://haveibeenpwned.com/PwnedWebsites#ExampleCo",
  }), byName, []);
  // repair alone still carries raw classes; normalize finish() is
  // what canonicalises every return path.
  const normalized = normalizeRecord(repaired);
  assert.deepEqual(normalized.data_types,
    ["Email Addresses", "Credentials"]);
  assert.ok(normalized.summary.includes("Email addresses, Passwords"));
});
test("3.14 CISA label passes through", () => {
  assert.deepEqual(canonicalDataTypes(["Vulnerability (CISA KEV)"]),
    ["Vulnerability (CISA KEV)"]);
});
test("3.20 duplicate canonical labels collapse", () => {
  assert.deepEqual(canonicalDataTypes(
    ["Email addresses", "Email Addresses"]), ["Email Addresses"]);
});
test("3.x normalize adds incident_key + canonical on RSS path", () => {
  const n = normalizeRecord(rec({
    source: "DataBreaches.net", country: "Unknown", us_state: "",
    title: "Alberta example authority hit by cyberattack",
    data_types: ["Data Breach Report"],
    url: "https://databreaches.net/2026/12/01/example/",
  }));
  assert.equal(n.country, "CA");
  assert.deepEqual(n.data_types, []);
  assert.equal(n.incident_key, "");
});

// ---- Hissa 4: validate-feed gate + workflow + regressions ----
const feed = (over = {}) => ({
  updated_at: "2026-12-19T00:00:00.000Z",
  total_alerts: 1,
  source_health: [{
    source: "Texas Attorney General", status: "ok", stored_count: 1,
  }],
  alerts: [rec()],
  ...over,
});
test("4.1 valid feed passes (Q19/Q20)", () => {
  assert.deepEqual(validateFeed(feed(), 250), []);
});
test("4.2 total mismatch fails", () => {
  assert.ok(validateFeed(feed({ total_alerts: 2 }), 250).length > 0);
});
test("4.3 over cap fails", () => {
  const alerts = Array.from({ length: 251 }, (_, i) => rec({
    id: `fake${String(i).padStart(12, "0")}`,
    url: `https://oag.my.site.com/x#BR-${String(i).padStart(7, "0")}`,
    summary: `Filing BR-${String(i).padStart(7, "0")}.`,
  }));
  assert.ok(validateFeed(feed({
    total_alerts: 251, alerts,
    source_health: [{
      source: "Texas Attorney General", status: "ok", stored_count: 251,
    }],
  }), 250).some((e) => e.includes("cap")));
});
test("4.4 duplicate id fails", () => {
  const f = feed({
    total_alerts: 2,
    alerts: [rec(), rec({
      url: "https://oag.my.site.com/x#BR-0000002",
      summary: "Filing BR-0000002.",
    })],
    source_health: [{
      source: "Texas Attorney General", status: "ok", stored_count: 2,
    }],
  });
  assert.ok(validateFeed(f, 250).some((e) => e.includes("duplicate id")));
});
test("4.5 empty id fails", () => {
  assert.ok(validateFeed(feed({ alerts: [rec({ id: "" })] }), 250)
    .some((e) => e.includes("empty id")));
});
test("4.6 severity outside enum fails", () => {
  assert.ok(validateFeed(feed({ alerts: [rec({ severity: "SEVERE" })] }), 250)
    .some((e) => e.includes("severity")));
});
test("4.7 invalid published_at fails", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ published_at: "not-a-date" })],
  }), 250).some((e) => e.includes("published_at")));
});
test("4.8 country USA fails, Unknown passes", () => {
  assert.ok(validateFeed(feed({ alerts: [rec({ country: "USA" })] }), 250)
    .some((e) => e.includes("country")));
  assert.deepEqual(validateFeed(feed({
    alerts: [rec({ country: "Unknown" })],
  }), 250), []);
});
test("4.9 http url fails (Q24)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ url: "http://oag.my.site.com/x#BR-0000001" })],
  }), 250).length > 0);
});
test("4.10 onion host fails (Q24)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ url: "https://example.onion/leak" })],
  }), 250).length > 0);
});
test("4.11 zip path fails (Q24)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ url: "https://databreaches.net/files/dump.zip" })],
  }), 250).length > 0);
});
test("4.12 non-allow-listed host fails (Q24)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ url: "https://evil.example.com/report" })],
  }), 250).some((e) => e.includes("allow-listed")));
});
test("4.13 homepage labelled exact fails (Q25)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({
      source: "Ransomware.live", url: "https://www.ransomware.live/",
      exact_source_link: true, incident_key: "example-co",
    })],
    source_health: [{
      source: "Ransomware.live", status: "ok", stored_count: 1,
    }],
  }), 250).some((e) => e.includes("exact_source_link")));
});
test("4.14 invented label in feed fails (Q22)", () => {
  assert.ok(validateFeed(feed({
    alerts: [rec({ data_types: ["Data Breach Report"] })],
  }), 250).some((e) => e.includes("invented")));
});
test("4.15 missing source_health fails (Q27)", () => {
  assert.ok(validateFeed(feed({ source_health: undefined }), 250)
    .some((e) => e.includes("source_health")));
});
test("4.16 missing incident_key fails", () => {
  const a = rec(); delete a.incident_key;
  assert.ok(validateFeed(feed({ alerts: [a] }), 250)
    .some((e) => e.includes("incident_key")));
});
test("4.17 workflow gate order + concurrency (Q36)", () => {
  const monitor = fs.readFileSync(
    path.join(here, "..", ".github", "workflows", "monitor.yml"), "utf8");
  const build = fs.readFileSync(
    path.join(here, "..", ".github", "workflows", "build-apk.yml"), "utf8");
  assert.ok(monitor.includes("concurrency:"));
  assert.ok(monitor.includes("group: breach-feed"));
  const order = ["node --test backend/monitor.test.mjs",
    "node backend/monitor.js", "node backend/validate-feed.mjs",
    "git commit"].map((s) => monitor.indexOf(s));
  assert.ok(order.every((i) => i >= 0), order.join(","));
  assert.ok(order[0] < order[1] && order[1] < order[2] &&
    order[2] < order[3], "test -> monitor -> validate -> commit");
  assert.ok(build.includes("concurrency:"));
  assert.ok(build.includes("group: build-apk"));
  // PR builds must never publish a release early.
  assert.ok(build.includes("pull_request:"));
  assert.ok(build.includes("github.event_name != 'pull_request'"));
});
test("4.18 keyword whole-word regression", () => {
  assert.equal(keywordMatches("bankruptcy filing", "bank"), false);
  assert.equal(keywordMatches("banks were hit", "bank"), true);
});
test("4.19 HIBP severity/tier regression", () => {
  assert.equal(hibpSeverity({
    count: 50_000_000, classes: [], verified: false,
    kind: "breach", isWatch: false,
  }), "HIGH");
  assert.equal(hibpSeverity({
    count: 10_000_000, classes: [], verified: true,
    kind: "breach", isWatch: false,
  }), "CRITICAL");
  assert.equal(hibpTier(false), "Unverified (HIBP)");
});
test("4.20 CISA known exact-match regression", () => {
  assert.equal(cisaRansomwareKnown("Unknown"), false);
  assert.equal(cisaRansomwareKnown("Known"), true);
});
test("4.x validator CLI exit codes", () => {
  const tmp = fs.mkdtempSync(path.join(here, ".validate-test-"));
  try {
    const good = path.join(tmp, "good.json");
    const bad = path.join(tmp, "bad.json");
    fs.writeFileSync(good, JSON.stringify(feed()));
    fs.writeFileSync(bad, JSON.stringify(feed({ total_alerts: 99 })));
    const script = path.join(here, "validate-feed.mjs");
    assert.equal(spawnSync(process.execPath, [script, good]).status, 0);
    assert.equal(spawnSync(process.execPath, [script, bad]).status, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---- v3.1 CISA structured fields (CISA-01..07,15,17,18) ----
const cisaRec = (over = {}) => rec({
  source: "CISA KEV", source_type: "CISA KEV",
  verification_tier: "CISA KEV", severity: "HIGH",
  title: "ExampleVendor ExampleProduct — CVE-2026-0001",
  summary: "Example vulnerability. CISA due date: 2026-12-22.",
  url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-0001",
  data_types: ["Vulnerability (CISA KEV)"], affected_count: 0,
  incident_key: "", ...over,
});
const catalogEntry = (over = {}) => ({
  cveID: "CVE-2026-0001", vendorProject: "ExampleVendor",
  product: "ExampleProduct", dueDate: "2026-12-22",
  requiredAction: "Apply vendor mitigations.",
  knownRansomwareCampaignUse: "Unknown", ...over,
});
test("v3.1 CISA-01 fresh fields exact from catalog", () => {
  assert.deepEqual(cisaFieldsFromCatalog(catalogEntry()), {
    cisa_due_date: "2026-12-22",
    cisa_required_action: "Apply vendor mitigations.",
    cisa_vendor: "ExampleVendor", cisa_product: "ExampleProduct",
  });
});
test("v3.1 CISA-02 stored backfill from catalog map", () => {
  const out = repairCisaRecord(cisaRec(),
    new Map([["CVE-2026-0001", catalogEntry()]]));
  assert.equal(out.cisa_due_date, "2026-12-22");
  assert.equal(out.cisa_product, "ExampleProduct");
  assert.equal(out.severity, "HIGH");
  assert.match(out.summary, /CISA due date: 2026-12-22\./);
});
test("v3.1 CISA-03 catalog unavailable keeps stored statement", () => {
  const stored = cisaRec({ ransomware_known: true, severity: "CRITICAL" });
  const out = repairCisaRecord(stored, new Map());
  assert.equal(out.severity, "CRITICAL");
  assert.equal(out.cisa_due_date, "2026-12-22"); // summary backfill
});
test("v3.1 CISA-04 CVE absent from loaded catalog: fields kept, known not stated", () => {
  const stored = cisaRec({
    ransomware_known: true, severity: "CRITICAL",
    cisa_due_date: "2026-12-22", cisa_product: "ExampleProduct",
  });
  const out = repairCisaRecord(stored,
    new Map([["CVE-2026-9999", catalogEntry({ cveID: "CVE-2026-9999" })]]));
  assert.equal(out.cisa_product, "ExampleProduct");
  assert.equal(out.severity, "HIGH");
  assert.equal(out.ransomware_known, false);
});
test("v3.1 CISA-05 invalid/blank due date absent", () => {
  assert.equal(validIsoDate("2026-13-40"), "");
  assert.equal(validIsoDate(""), "");
  assert.equal(cisaFieldsFromCatalog(
    catalogEntry({ dueDate: "2026-13-40" })).cisa_due_date, undefined);
});
test("v3.1 CISA-06 long required action trimmed with ellipsis", () => {
  const out = trimCatalogText("word ".repeat(400));
  assert.ok(out.length <= 1000);
  assert.ok(out.endsWith("…"));
});
test("v3.1 CISA-07 blank required action absent", () => {
  assert.equal(cisaFieldsFromCatalog(
    catalogEntry({ requiredAction: "  " })).cisa_required_action, undefined);
});
test("v3.1 CISA-15 known + due: CRITICAL, known sentence once", () => {
  const out = repairCisaRecord(cisaRec({
    summary: "Example. CISA due date: 2026-12-22. Known ransomware campaign use.",
  }), new Map([["CVE-2026-0001",
    catalogEntry({ knownRansomwareCampaignUse: "Known" })]]));
  assert.equal(out.severity, "CRITICAL");
  assert.equal(out.summary.match(/Known ransomware/g).length, 1);
});
test("v3.1 CISA-17 cisa fields stripped on non-CISA normalize", () => {
  const out = normalizeRecord(rec({ cisa_due_date: "2026-12-22" }));
  assert.equal(out.cisa_due_date, undefined);
});
test("v3.1 CISA-18 validator summary/structured mismatch fails", () => {
  const bad = feed({ alerts: [cisaRec({ cisa_due_date: "2026-12-23" })],
    total_alerts: 1 });
  assert.ok(validateFeed(bad).some((e) => e.includes("summary due date")));
  const good = feed({ alerts: [cisaRec({ cisa_due_date: "2026-12-22" })],
    total_alerts: 1,
    source_health: [{ source: "CISA KEV", status: "ok", stored_count: 1 }] });
  assert.deepEqual(validateFeed(good), []);
});
// ---- v3.1 CA gate outcome: PDF-only, dates structured, no detail ----
test("v3.1 CA dates structured from summary, count untouched", () => {
  const out = normalizeRecord(rec({
    source: "California Attorney General", us_state: "CA",
    summary: "Official California AG breach filing. " +
      "Breach date(s): 10/27/2026, 10/28/2026. Reported: 12/18/2026. " +
      "The public list does not state affected count or data categories; " +
      "see the official notice.",
    data_types: [], affected_count: 0,
    url: "https://oag.ca.gov/ecrime/databreach/reports/sb24-000000",
  }));
  assert.deepEqual(out.ca_breach_dates, ["2026-10-27", "2026-10-28"]);
  assert.equal(out.affected_count, 0);
  assert.equal(out.ca_notice_count, undefined);
  assert.equal(out.severity, "MEDIUM");
});
test("v3.1 CA fields stripped on non-CA, validator rejects them", () => {
  const out = normalizeRecord(rec({ ca_breach_dates: ["2026-10-27"] }));
  assert.equal(out.ca_breach_dates, undefined);
  const bad = feed({ alerts: [rec({ ca_breach_dates: ["2026-10-27"] })],
    total_alerts: 1 });
  assert.ok(validateFeed(bad).some((e) => e.includes("non-CA")));
});
// ---- v3.1 feed_quality (Q37-Q52 backend counts) ----
test("v3.1 feedQuality exact counts, CISA not count-not-stated", () => {
  const alerts = [
    rec({ id: "a1" }),
    rec({ id: "a2", source: "California Attorney General",
      affected_count: 0, incident_key: "example-co" }),
    cisaRec({ id: "a3" }),
    rec({ id: "a4", source: "Have I Been Pwned", country: "Unknown",
      severity: "CRITICAL", incident_key: "other-co" }),
  ];
  const q = feedQuality(alerts, "2026-12-19T00:00:00.000Z");
  assert.equal(q.total, 4);
  assert.equal(q.us, 3);
  assert.equal(q.country_not_stated, 1);
  assert.equal(q.incident_groups, 1);
  assert.equal(q.count_not_stated_official["California Attorney General"], 1);
  assert.equal(q.count_not_stated_official["CISA KEV"], undefined);
  assert.ok(q.warnings.some((w) => w.includes("California AG")));
});
test("v3.1 validator feed_quality recount mismatch fails (Q51 gate)", () => {
  const alerts = [rec()];
  const good = feed({ alerts, total_alerts: 1,
    feed_quality: feedQuality(alerts, "2026-12-19T00:00:00.000Z") });
  assert.deepEqual(validateFeed(good), []);
  const bad = feed({ alerts, total_alerts: 1,
    feed_quality: { ...feedQuality(alerts, null), total: 99 } });
  assert.ok(validateFeed(bad).some((e) => e.includes("feed_quality.total")));
});
// ---- v3.1 readiness khaami 1-3 ----
test("v3.1 duplicate warning counts distinct records once", () => {
  const dup = rec({ id: "dup1" });
  const q = feedQuality([dup, { ...dup }], null);
  assert.equal(q.duplicate_id_extra, 1);
  assert.ok(q.warnings.some(
    (w) => w.startsWith("1 duplicate record(s)")));
});
test("v3.1 CA stale detail fields stripped on CA normalize", () => {
  const out = normalizeRecord(rec({
    source: "California Attorney General", us_state: "CA",
    ca_detail_status: "checked", ca_notice_count: 5000,
    affected_count: 0,
    url: "https://oag.ca.gov/ecrime/databreach/reports/sb24-000001",
  }));
  assert.equal(out.ca_detail_status, undefined);
  assert.equal(out.ca_notice_count, undefined);
  const bad = feed({ total_alerts: 1, alerts: [rec({
    source: "California Attorney General", ca_notice_count: 0 })] });
  assert.ok(validateFeed(bad).some((e) => e.includes("PDF-only")));
});
test("v3.1 validator recounts every feed_quality key", () => {
  const alerts = [rec()];
  const base = feedQuality(alerts, null);
  for (const patch of [
    { severity: { MEDIUM: 99 } },
    { by_source: { "Texas Attorney General": 99 } },
    { count_not_stated_official: { "Texas Attorney General": 99 } },
    { incident_group_records: 99 },
    { invented_label_occurrences: 99 },
    { warnings: ["hand-edited"] },
  ]) {
    const bad = feed({ alerts, total_alerts: 1,
      feed_quality: { ...base, ...patch } });
    assert.ok(validateFeed(bad).some(
      (e) => e.includes("feed_quality.")), JSON.stringify(patch));
  }
});

// ---- v3.2.3 Batch B sector (backend share of sector tests) ----
const ransomwareRec = (over = {}) => rec({
  source: "Ransomware.live",
  title: "Example Co — ExampleGroup",
  summary: "Sector: Healthcare | Country: US.",
  url: "https://www.ransomware.live/",
  exact_source_link: false,
  incident_key: "example-co",
  ...over,
});
test("sector-1 summary backfill parses stated sector", () => {
  const out = normalizeRecord(ransomwareRec());
  assert.equal(out.sector, "Healthcare");
  assert.equal(sectorFromSummary("Sector: Financial Services | Country: GB."),
    "Financial Services");
  // Strict pattern only: other summary text is never a sector.
  assert.equal(sectorFromSummary("Healthcare company breached."), "");
});
test("sector-2 Not Found and N/A clean to empty", () => {
  for (const s of ["Not Found", "N/A", "NA", "Unknown", "null", "  "]) {
    assert.equal(cleanSectorValue(s), "", s);
    const out = normalizeRecord(ransomwareRec({
      summary: `Sector: ${s} | Country: US.` }));
    assert.equal(out.sector, "", s);
  }
});
test("sector-3 unknown/new sector wording kept, Other kept", () => {
  assert.equal(cleanSectorValue("  Space   Tourism "), "Space Tourism");
  assert.equal(cleanSectorValue("Other"), "Other");
  const out = normalizeRecord(ransomwareRec({ sector: "Space Tourism" }));
  assert.equal(out.sector, "Space Tourism");
});
test("sector-4 non-ransomware sector stripped, never guessed", () => {
  const hhs = normalizeRecord(rec({
    source: "HHS OCR HIPAA Breach Portal", sector: "Healthcare" }));
  assert.equal(hhs.sector, undefined);
  const tx = normalizeRecord(rec({ sector: "Financial Services" }));
  assert.equal(tx.sector, undefined);
});
test("sector-5 backfill idempotent, stated field wins", () => {
  const once = normalizeRecord(ransomwareRec());
  const twice = normalizeRecord(once);
  assert.deepEqual(twice, once);
  const stated = normalizeRecord(ransomwareRec({
    sector: "Technology" }));
  assert.equal(stated.sector, "Technology");
  assert.deepEqual(normalizeRecord(stated), stated);
});
test("sector-9 URL-like and over-long values clean to empty", () => {
  assert.equal(cleanSectorValue("https://example.invalid/x"), "");
  assert.equal(cleanSectorValue("example.onion"), "");
  assert.equal(cleanSectorValue("a/b"), "");
  assert.equal(cleanSectorValue("x".repeat(81)), "");
  assert.equal(cleanSectorValue("x".repeat(80)), "x".repeat(80));
});
test("sector-10 validate gate: placeholder/non-ransomware fail", () => {
  const badPlaceholder = feed({ alerts: [ransomwareRec({
    sector: "Not Found" })],
    source_health: [{ source: "Ransomware.live", status: "ok",
      stored_count: 1 }] });
  assert.ok(validateFeed(badPlaceholder)
    .some((e) => e.includes("sector placeholder")));
  const badSource = feed({ alerts: [rec({ sector: "Healthcare" })] });
  assert.ok(validateFeed(badSource)
    .some((e) => e.includes("non-ransomware")));
  const good = feed({ alerts: [ransomwareRec({ sector: "" })],
    source_health: [{ source: "Ransomware.live", status: "ok",
      stored_count: 1 }] });
  assert.deepEqual(validateFeed(good), []);
  // Absent sector (pre-backfill feed) is not a failure.
  const absent = feed({ alerts: [ransomwareRec()],
    source_health: [{ source: "Ransomware.live", status: "ok",
      stored_count: 1 }] });
  assert.deepEqual(validateFeed(absent), []);
});
test("sector refresh changed-count includes sector", () => {
  const stored = [ransomwareRec({ sector: "" })];
  const fetched = [ransomwareRec({ sector: "Healthcare" })];
  const { records, refreshed } = refreshStoredRecords(stored, fetched);
  assert.equal(records[0].sector, "Healthcare");
  assert.equal(refreshed, 1);
});
