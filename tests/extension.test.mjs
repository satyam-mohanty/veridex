import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const config = (await readFile(new URL("../veridex-extension/config.js", import.meta.url), "utf8")).replaceAll("export ", "");
const worker = (await readFile(new URL("../veridex-extension/background.js", import.meta.url), "utf8")).replace(/^import .*\n/, "");
const verdict = { risk_level: "HIGH", risk_score: 80, confidence: .9, reasons: ["Suspicious URL"] };
const tick = () => new Promise(resolve => setImmediate(resolve));

function harness(fetchImpl, initial = {}, timeoutMs) {
  const local = structuredClone(initial);
  const session = {};
  const badges = {};
  const events = {};
  const tabs = [{ id: 1, url: "https://example.com/login" }];
  const event = name => ({ addListener: listener => { events[name] = listener; } });
  const storage = data => ({
    async get(keys) {
      return Object.fromEntries((Array.isArray(keys) ? keys : [keys]).filter(key => key in data).map(key => [key, structuredClone(data[key])]));
    },
    async set(values) { Object.assign(data, structuredClone(values)); },
    async remove(key) { delete data[key]; }
  });
  const chrome = {
    storage: { local: storage(local), session: storage(session) },
    action: {
      async setBadgeText({ tabId, text }) { badges[tabId] = text; },
      async setBadgeBackgroundColor() {}
    },
    tabs: { async query() { return tabs; }, async get(id) { return tabs.find(tab => tab.id === id); }, onRemoved: event("removed") },
    webNavigation: { onCompleted: event("completed"), onBeforeNavigate: event("before") },
    runtime: { id: "veridex-test", onMessage: event("message"), onInstalled: event("installed"), onStartup: event("startup") },
    alarms: { async create() {}, onAlarm: event("alarm") }
  };
  const context = vm.createContext({ chrome, URL, AbortController, setTimeout, clearTimeout, crypto: webcrypto, fetch: fetchImpl, console });
  vm.runInContext((timeoutMs ? config.replace(/REQUEST_TIMEOUT_MS = \d+/, `REQUEST_TIMEOUT_MS = ${timeoutMs}`) : config) + "\n" + worker, context);
  const send = message => new Promise(resolve => events.message(message, { id: chrome.runtime.id }, resolve));
  return { local, session, badges, events, tabs, send };
}

const response = data => ({ ok: true, async json() { return data; } });

test("safe list normalizes legacy URLs and bypasses silent and navigation requests", async () => {
  let calls = 0;
  const app = harness(async () => { calls++; return response(verdict); }, { user_safe_list: ["https://EXAMPLE.com/account"] });
  const result = await app.send({ type: "SCAN_URL_SILENT", url: "http://example.com/other" });
  assert.equal(result.user_override, true);
  assert.equal(result.confidence, null);
  await app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  assert.equal(calls, 0);
  assert.equal(app.session[1].user_override, true);
  assert.equal(app.badges[1], "✓");
  const sibling = await app.send({ type: "SCAN_URL_SILENT", url: "https://other.example.com/" });
  assert.equal(sibling.risk_score, 80);
  assert.equal(calls, 1);
});

test("report is immediate, survives unavailable feedback and defeats an in-flight verdict", async () => {
  let release;
  const app = harness(url => url.endsWith("/feedback") ? Promise.resolve(response({ status: "queued_local" })) : new Promise(resolve => { release = resolve; }));
  const scan = app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  while (!release) await tick();
  const report = await app.send({ type: "REPORT_SAFE", url: "https://example.com/login" });
  assert.equal(report.success, true);
  assert.deepEqual(app.local.user_safe_list, ["example.com"]);
  assert.equal(app.session[1].user_override, true);
  assert.equal(app.badges[1], "✓");
  release(response(verdict));
  await scan;
  await tick();
  assert.equal(app.session[1].user_override, true);
  assert.equal(app.local.feedback_queue.length, 1);
});

test("removing an override rescans all matching tabs and drops the pending report", async () => {
  let scans = 0;
  const app = harness(async () => { scans++; return response(verdict); }, {
    user_safe_list: ["example.com"], feedback_queue: [{ id: "queued", input: "https://example.com/" }]
  });
  const result = await app.send({ type: "REMOVE_SAFE", url: "https://example.com/login" });
  assert.equal(result.success, true);
  for (let i = 0; i < 20 && app.session[1]?.status !== "complete"; i++) await tick();
  assert.equal(app.local.user_safe_list.length, 0);
  assert.equal(app.local.feedback_queue.length, 0);
  assert.equal(app.session[1].risk_score, 80);
  assert.equal(scans, 1);
});

test("late navigation response cannot replace a newer tab result", async () => {
  let release;
  const app = harness(() => new Promise(resolve => { release = resolve; }), { user_safe_list: ["safe.example"] });
  const scan = app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  while (!release) await tick();
  app.events.before({ tabId: 1, frameId: 0 });
  app.tabs[0].url = "https://safe.example/";
  await app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  release(response(verdict));
  await scan;
  assert.equal(app.session[1].url, "https://safe.example/");
  assert.equal(app.badges[1], "✓");
});

test("failed scans retry twice and never create a safe result", async () => {
  let calls = 0;
  const app = harness(async () => { calls++; throw new Error("network"); });
  await app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  assert.equal(calls, 2);
  assert.equal(app.session[1].status, "error");
  assert.equal(app.badges[1], "?");
  assert.equal(app.local.scan_history, undefined);
});

test("successful feedback sync removes only committed entries", async () => {
  const app = harness(async () => response({ status: "received" }), { feedback_queue: [{ id: "committed", input: "https://example.com/" }] });
  app.events.alarm({ name: "sync-feedback" });
  for (let i = 0; i < 20 && app.local.feedback_queue.length; i++) await tick();
  assert.equal(app.local.feedback_queue.length, 0);
});

test("concurrent reports keep both domains and reject non-HTTP URL overrides", async () => {
  const app = harness(async () => response({ status: "queued_local" }));
  await Promise.all([app.send({ type: "REPORT_SAFE", url: "https://example.com/" }), app.send({ type: "REPORT_SAFE", url: "https://second.example/" })]);
  assert.deepEqual(app.local.user_safe_list.sort(), ["example.com", "second.example"]);
  assert.equal((await app.send({ type: "REPORT_SAFE", url: "javascript:alert(1)" })).success, false);
});

test("manifest grants only the configured API host and popup uses local resources", async () => {
  const manifest = JSON.parse(await readFile(new URL("../veridex-extension/manifest.json", import.meta.url)));
  assert.deepEqual(manifest.host_permissions, ["https://phishshield-api.onrender.com/*"]);
  assert.deepEqual(manifest.permissions.sort(), ["alarms", "storage", "tabs", "webNavigation"]);
  const html = await readFile(new URL("../veridex-extension/popup/popup.html", import.meta.url), "utf8");
  assert.doesNotMatch(html, /\sstyle=|\son\w+=|https:\/\//);
  assert.match(html, /data-type="review"/);
});

test("expired session scan recovers to a retryable state after worker interruption", async () => {
  const app = harness(async () => response(verdict));
  app.session[1] = { url: "https://example.com/", status: "scanning", started_at: Date.now() - 61000 };
  const result = await app.send({ type: "GET_CURRENT_SCAN", tabId: 1 });
  assert.equal(result.status, "error");
  assert.equal(app.badges[1], "?");
});

test("requests that never respond are aborted and leave a retryable tab", async () => {
  let aborted = 0;
  const app = harness((url, options) => new Promise((resolve, reject) => {
    options.signal.addEventListener("abort", () => {
      aborted++;
      reject(new Error("timeout"));
    });
  }), {}, 5);
  await app.send({ type: "SCAN_CURRENT_TAB", tabId: 1 });
  assert.equal(aborted, 2);
  assert.equal(app.session[1].status, "error");
});
