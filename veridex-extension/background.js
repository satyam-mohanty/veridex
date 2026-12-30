import { API_BASE_URL, REQUEST_TIMEOUT_MS, REQUEST_ATTEMPTS, normalizeUrl, safeDomain } from "./config.js";

const inFlight = new Map();
const textScans = new Map();
const generations = new Map();
const tabWrites = new Map();
let localWrites = Promise.resolve();
let syncing = false;

function mutateLocal(update) {
  const operation = localWrites.then(async () => {
    const data = await chrome.storage.local.get(["user_safe_list", "scan_history", "feedback_queue"]);
    return chrome.storage.local.set(await update(data));
  });
  localWrites = operation.catch(() => {});
  return operation;
}

async function api(path, body, onWaiting = () => {}) {
  let lastError;
  for (let attempt = 0; attempt < REQUEST_ATTEMPTS; attempt++) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    const waiting = setTimeout(() => { Promise.resolve(onWaiting()).catch(() => {}); }, 3500);
    try {
      const response = await fetch(`${API_BASE_URL}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
        credentials: "omit",
        cache: "no-store"
      });
      if (!response.ok) {
        const error = new Error("The scan could not finish. Please try again.");
        error.retryable = response.status === 429 || response.status >= 500;
        throw error;
      }
      return await response.json();
    } catch (error) {
      lastError = error;
      if (error.retryable === false) break;
      await onWaiting();
    } finally {
      clearTimeout(timeout);
      clearTimeout(waiting);
    }
  }
  throw lastError;
}

async function isUserSafe(url) {
  await localWrites;
  const { user_safe_list = [] } = await chrome.storage.local.get("user_safe_list");
  return user_safe_list.some(value => safeDomain(value) === safeDomain(url));
}

function markedSafe(url) {
  return {
    url, status: "complete", input_type: "url", risk_level: "SAFE", risk_score: 0,
    label: "legitimate", confidence: null, user_override: true,
    reasons: ["You marked this hostname safe on this device. This is a personal preference, not an AI verdict."],
    redirect_count: 0, redirect_chain: [url], final_url: url, final_url_safe: true,
    scan_timestamp: new Date().toISOString()
  };
}

function setTab(tabId, value, generation = generations.get(tabId)) {
  const operation = (tabWrites.get(tabId) || Promise.resolve()).catch(() => {}).then(async () => {
    if (generations.get(tabId) !== generation) return;
    await chrome.storage.session.set({ [String(tabId)]: value });
    const complete = value.status === "complete";
    const safe = ["LOW", "SAFE"].includes(value.risk_level);
    const medium = ["MEDIUM", "MODERATE", "SUSPICIOUS"].includes(value.risk_level);
    await Promise.all([
      chrome.action.setBadgeText({ tabId, text: complete ? (safe ? "✓" : medium ? "!" : "!!") : value.status === "error" ? "?" : "…" }),
      chrome.action.setBadgeBackgroundColor({ tabId, color: complete ? (safe ? "#16a878" : medium ? "#b77a12" : "#d44b5b") : "#68768e" })
    ]);
  });
  tabWrites.set(tabId, operation);
  void operation.finally(() => {
    if (tabWrites.get(tabId) === operation) tabWrites.delete(tabId);
  }).catch(() => {});
  return operation;
}

async function addHistory(url, result, inputType = "url") {
  await mutateLocal(data => ({ scan_history: [
    { url: inputType === "url" ? url : `${inputType.toUpperCase()} scan`, input_type: inputType,
      risk_level: result.risk_level, user_override: !!result.user_override, timestamp: Date.now() },
    ...(data.scan_history || [])
  ].slice(0, 20) }));
}

async function scanUrl(value, onWaiting) {
  const url = normalizeUrl(value);
  if (await isUserSafe(url)) return markedSafe(url);
  if (!inFlight.has(url)) {
    const task = api("/scan/url/chain", { url }, onWaiting)
      .finally(() => inFlight.delete(url));
    inFlight.set(url, task);
  }
  const result = await inFlight.get(url);
  if (await isUserSafe(url)) return markedSafe(url);
  if (!result.risk_level || !Number.isFinite(result.risk_score)) throw new Error("Invalid scan response.");
  return { ...result, url, status: "complete" };
}

async function scanTab(tabId, value) {
  const url = normalizeUrl(value);
  const generation = (generations.get(tabId) || 0) + 1;
  generations.set(tabId, generation);
  const current = () => generations.get(tabId) === generation;
  const startedAt = Date.now();
  await setTab(tabId, { url, status: "scanning", started_at: startedAt });
  try {
    const result = await scanUrl(url, async () => {
      if (current()) await setTab(tabId, { url, status: "waking", started_at: startedAt });
    });
    if (current()) {
      await setTab(tabId, result);
      await addHistory(url, result);
    }
    return result;
  } catch {
    if (current()) await setTab(tabId, { url, status: "error" });
    return null;
  }
}

async function syncFeedback() {
  if (syncing) return;
  syncing = true;
  try {
    await localWrites;
    const { feedback_queue = [] } = await chrome.storage.local.get("feedback_queue");
    for (const entry of feedback_queue) {
      const response = await api("/feedback", entry);
      if (response.status !== "received") throw new Error("Feedback is not durably stored yet.");
      await mutateLocal(data => ({ feedback_queue: (data.feedback_queue || []).filter(item => item.id !== entry.id) }));
    }
  } catch {
    await chrome.alarms.create("sync-feedback", { delayInMinutes: 2 });
  } finally {
    syncing = false;
  }
}

async function changeSafe(url, remove) {
  const domain = safeDomain(normalizeUrl(url));
  await mutateLocal(data => {
    const domains = new Set((data.user_safe_list || []).map(safeDomain).filter(Boolean));
    if (remove) domains.delete(domain);
    else domains.add(domain);
    const changes = { user_safe_list: [...domains] };
    if (!remove) {
      changes.feedback_queue = [...(data.feedback_queue || []), {
        id: crypto.randomUUID(), input: `https://${domain}/`, input_type: "url", correct_label: "legitimate"
      }].slice(-100);
    } else {
      changes.feedback_queue = (data.feedback_queue || []).filter(item => safeDomain(item.input) !== domain);
    }
    return changes;
  });
  const tabs = await chrome.tabs.query({});
  await Promise.all(tabs.filter(tab => tab.url && safeDomain(tab.url) === domain).map(async tab => {
    generations.set(tab.id, (generations.get(tab.id) || 0) + 1);
    if (remove) {
      await setTab(tab.id, { url: tab.url, status: "scanning" });
      void scanTab(tab.id, tab.url).catch(() => {});
    } else {
      await setTab(tab.id, markedSafe(tab.url));
    }
  }));
  if (!remove) void syncFeedback();
  return { success: true, domain };
}

async function handleMessage(message, sender) {
  switch (message.type) {
    case "OPEN_LINK_WARNING": {
      if (!sender.tab?.id) throw new Error("A website tab is required.");
      const url = normalizeUrl(message.url);
      const id = crypto.randomUUID();
      const saved = await chrome.storage.session.get(null);
      const existing = Object.keys(saved).filter(key => key.startsWith("link_warning_"));
      if (existing.length >= 50) await chrome.storage.session.remove(existing.slice(0, existing.length - 49));
      const result = message.result || {};
      await chrome.storage.session.set({ [`link_warning_${id}`]: {
        url, tabId: sender.tab.id, expires: Date.now() + 30 * 60 * 1000,
        result: { final_url: result.final_url || url, redirect_chain: (result.redirect_chain || [url]).slice(0, 10), reasons: (result.reasons || []).slice(0, 8) }
      } });
      await chrome.tabs.update(sender.tab.id, { url: chrome.runtime.getURL(`warning/warning.html?id=${id}`) });
      return { success: true };
    }
    case "GET_LINK_WARNING":
    case "CONTINUE_LINK_WARNING": {
      if (!sender.url?.startsWith(chrome.runtime.getURL("warning/warning.html")) || !/^[\w-]{36}$/.test(message.id || "")) throw new Error("Invalid warning request.");
      const key = `link_warning_${message.id}`;
      const record = (await chrome.storage.session.get(key))[key];
      if (!record || record.expires < Date.now()) throw new Error("This warning has expired.");
      if (sender.tab?.id && sender.tab.id !== record.tabId) throw new Error("Wrong tab.");
      if (message.type === "CONTINUE_LINK_WARNING") {
        await chrome.storage.session.remove(key);
        return { url: record.url };
      }
      return record;
    }

    case "GET_CURRENT_SCAN": {
      const key = String(message.tabId ?? sender.tab?.id);
      const result = (await chrome.storage.session.get(key))[key] || null;
      if (result && ["scanning", "waking"].includes(result.status) && Date.now() - (result.started_at || 0) > 60000) {
        generations.set(Number(key), (generations.get(Number(key)) || 0) + 1);
        const expired = { url: result.url, status: "error" };
        await setTab(Number(key), expired);
        return expired;
      }
      return result;
    }
    case "GET_HISTORY":
      return (await chrome.storage.local.get("scan_history")).scan_history || [];
    case "REPORT_SAFE":
      if (message.inputType && message.inputType !== "url") {
        await mutateLocal(data => ({ feedback_queue: [...(data.feedback_queue || []), {
          id: crypto.randomUUID(), input: message.text || message.url,
          input_type: message.inputType, correct_label: "legitimate"
        }].slice(-100) }));
        void syncFeedback();
        return { success: true };
      }
      return changeSafe(message.url, false);
    case "REMOVE_SAFE":
      return changeSafe(message.url, true);
    case "SCAN_CURRENT_TAB": {
      const tab = await chrome.tabs.get(message.tabId);
      return scanTab(tab.id, tab.url);
    }
    case "SCAN_URL_SILENT": {
      try {
        const result = await scanUrl(message.url);
        await addHistory(message.url, result);
        return result;
      } catch {
        return null;
      }
    }
    case "SCAN_TEXT": {
      if (!["email", "sms", "review"].includes(message.scanType)) throw new Error("Choose a scan type.");
      const key = JSON.stringify([message.scanType, message.text, message.sender || "", message.subject || "", message.links || [], message.includeExplanation !== false]);
      let entry = textScans.get(key);
      if (!entry || entry.expires < Date.now()) {
        if (textScans.size >= 32) textScans.delete(textScans.keys().next().value);
        entry = { expires: Date.now() + 30000, task: api(`/scan/${message.scanType}`, {
          text: message.text, include_explanation: message.includeExplanation !== false,
          ...(message.scanType === "email" ? { sender: message.sender || "", subject: message.subject || "", links: (message.links || []).slice(0, 20) } : {})
        }) };
        textScans.set(key, entry);
        void entry.task.catch(() => { if (textScans.get(key) === entry) textScans.delete(key); });
      }
      const data = await entry.task;
      await addHistory("", data, message.scanType);
      return { success: true, data };
    }
    default:
      throw new Error("Unknown request.");
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  handleMessage(message, sender).then(sendResponse).catch(() => sendResponse({ success: false, error: "Unable to finish. Please try again." }));
  return true;
});

chrome.webNavigation.onBeforeNavigate.addListener(({ tabId, frameId }) => {
  if (frameId !== 0) return;
  generations.set(tabId, (generations.get(tabId) || 0) + 1);
  const clear = (tabWrites.get(tabId) || Promise.resolve()).catch(() => {}).then(async () => {
    await chrome.storage.session.remove(String(tabId));
    await chrome.action.setBadgeText({ tabId, text: "" });
  });
  tabWrites.set(tabId, clear);
  void clear.catch(() => {});
});
chrome.webNavigation.onCompleted.addListener(({ tabId, frameId, url }) => {
  if (frameId === 0 && /^https?:\/\//i.test(url)) void scanTab(tabId, url).catch(() => {});
});
chrome.tabs.onRemoved.addListener(tabId => {
  generations.delete(tabId);
  void chrome.storage.session.remove(String(tabId));
});
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === "sync-feedback") void syncFeedback();
});
chrome.runtime.onStartup.addListener(() => { void syncFeedback(); });
chrome.runtime.onInstalled.addListener(() => { void syncFeedback(); });
