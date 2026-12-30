import { API_BASE_URL, normalizeUrl, safeDomain } from "../config.js";

const $ = id => document.getElementById(id);
const send = message => chrome.runtime.sendMessage(message);
$("privacy-link").href = `${API_BASE_URL}/privacy`;
let tab;
let scanType = "url";
let manualUrl = "";
let manualResult;
let manualBusy = false;
let manualWaking = false;
let currentState = "ready";
let currentWatchdog;

function status() {
  const state = manualBusy ? (manualWaking ? "waking" : "scanning") : currentState;
  $("scanner-status").dataset.state = state;
  $("scanner-status").textContent = { ready: "Ready", complete: "Connected", scanning: "Scanning", waking: "Waking up scanner…", error: "Offline" }[state] || "Ready";
}

function tone(result) {
  return ["LOW", "SAFE"].includes(result.risk_level) ? "safe" : ["MEDIUM", "MODERATE", "SUSPICIOUS"].includes(result.risk_level) ? "warning" : "danger";
}

function render(prefix, result) {
  const root = $(`${prefix}-result`);
  root.hidden = false;
  root.dataset.tone = tone(result);
  $(`${prefix}-badge`).textContent = result.user_override ? "✓ Marked safe" : tone(result) === "safe" ? "✓ Safe · Low risk" : tone(result) === "warning" ? "⚠ Warning" : "⚠ High risk";
  $(`${prefix}-confidence`).textContent = result.user_override ? "Your preference" : `${Math.round(Math.min(1, Math.max(0, result.confidence || 0)) * 100)}% confidence`;
  if (result.input_type === "email" && tone(result) === "safe" && result.category) {
    $(`${prefix}-badge`).textContent = { promotional: "Promotional", transactional: "Transactional", banking: "Banking", general: "Message", spam: "Unwanted mail" }[result.category] || "Message";
  }
  if (result.input_type === "email" && tone(result) === "safe" && result.category) $(`${prefix}-confidence`).textContent = "Email type";
  $(`${prefix}-score`).textContent = result.user_override ? "Overridden" : `${result.risk_score}/100`;
  $(`${prefix}-progress`).value = Math.min(100, Math.max(0, result.risk_score || 0));
  $(`${prefix}-reasons`).replaceChildren(...(result.reasons?.length ? result.reasons : ["No suspicious signals detected. A low score does not guarantee safety."]).map(reason => {
    const item = document.createElement("li");
    item.textContent = /training|model|signature|template/i.test(reason) ? "Something looks unusual. Check the sender or website before continuing." : reason;
    return item;
  }));
  if (prefix === "current") {
    $("current-warning").hidden = tone(result) === "safe";
    $("mark-safe").hidden = !!result.user_override;
    $("override-note").hidden = !result.user_override;
  } else {
    $("manual-safe-actions").hidden = !manualUrl;
    $("manual-mark-safe").hidden = !!result.user_override;
    $("manual-undo-safe").hidden = !result.user_override;
  }
}

function renderCurrent(result) {
  if (result?.url !== tab?.url && result?.url !== normalizeCurrent()) result = null;
  clearTimeout(currentWatchdog);
  currentState = result?.status || "ready";
  if (["scanning", "waking"].includes(currentState)) {
    const remaining = Math.max(0, 60000 - (Date.now() - (result.started_at || Date.now())));
    currentWatchdog = setTimeout(() => renderCurrent({ url: tab.url, status: "error" }), remaining);
  }
  $("current-result").hidden = true;
  $("current-empty").hidden = true;
  $("current-loading").hidden = !["scanning", "waking"].includes(currentState);
  $("current-loading-text").textContent = currentState === "waking" ? "Waking up scanner…" : "Scanning website…";
  $("rescan").disabled = ["scanning", "waking"].includes(currentState);
  if (result?.risk_level) render("current", result);
  else if (!["scanning", "waking"].includes(currentState)) {
    $("current-empty").hidden = false;
    $("current-empty").textContent = currentState === "error" ? "This scan is taking longer than expected. Try again in a moment." : "Scan this website to check for suspicious patterns.";
  }
  status();
}

function normalizeCurrent() {
  try { return normalizeUrl(tab?.url); } catch { return ""; }
}

async function loadLists() {
  const { scan_history = [], user_safe_list = [] } = await chrome.storage.local.get(["scan_history", "user_safe_list"]);
  $("history-list").replaceChildren(...scan_history.slice(0, 5).map(entry => {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.className = "history-name";
    name.textContent = entry.input_type && entry.input_type !== "url" ? entry.url : safeDomain(entry.url) || entry.url;
    name.title = entry.url;
    const risk = document.createElement("span");
    risk.className = "history-risk";
    risk.dataset.tone = tone(entry);
    risk.textContent = entry.user_override ? "Marked safe" : entry.risk_level;
    item.append(name, risk);
    return item;
  }));
  if (!scan_history.length) $("history-list").textContent = "Your scans will appear here.";
  $("safe-list").replaceChildren(...[...new Set(user_safe_list.map(safeDomain).filter(Boolean))].map(domain => {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.className = "history-name";
    name.textContent = domain;
    const remove = document.createElement("button");
    remove.className = "text-button";
    remove.textContent = "Remove";
    remove.setAttribute("aria-label", `Remove ${domain} from safe sites`);
    remove.addEventListener("click", () => updateSafe(`https://${domain}/`, true));
    item.append(name, remove);
    return item;
  }));
  if (!user_safe_list.length) $("safe-list").textContent = "No personal safe sites yet.";
}

async function updateSafe(url, remove = false) {
  try {
    const response = await send({ type: remove ? "REMOVE_SAFE" : "REPORT_SAFE", url });
    if (!response?.success) throw new Error();
    $("notice").textContent = remove ? "Removed. Future scans will check this hostname again." : "Marked safe. You can undo this any time.";
    $("notice").hidden = false;
    if (manualResult && safeDomain(url) === safeDomain(manualUrl)) {
      if (remove) {
        $("manual-result").hidden = true;
        manualResult = null;
      } else {
        manualResult = { ...manualResult, user_override: true, risk_level: "SAFE", risk_score: 0, reasons: ["You marked this hostname safe on this device."] };
        render("manual", manualResult);
      }
    }
    renderCurrent(await send({ type: "GET_CURRENT_SCAN", tabId: tab?.id }));
    await loadLists();
  } catch {
    $("notice").textContent = "Could not update your preference. Please try again.";
    $("notice").hidden = false;
  }
}

$("mark-safe").addEventListener("click", () => updateSafe(tab.url));
$("undo-safe").addEventListener("click", () => updateSafe(tab.url, true));
$("manual-mark-safe").addEventListener("click", () => updateSafe(manualUrl));
$("manual-undo-safe").addEventListener("click", () => updateSafe(manualUrl, true));
$("rescan").addEventListener("click", () => {
  renderCurrent({ url: tab.url, status: "scanning" });
  void send({ type: "SCAN_CURRENT_TAB", tabId: tab.id }).catch(() => renderCurrent({ url: tab.url, status: "error" }));
});

document.querySelectorAll(".tab").forEach(button => button.addEventListener("click", () => {
  if (manualBusy) return;
  scanType = button.dataset.type;
  document.querySelectorAll(".tab").forEach(other => {
    other.classList.toggle("selected", other === button);
    other.setAttribute("aria-pressed", String(other === button));
  });
  $("manual-input").placeholder = scanType === "url" ? "Paste a website address…" : `Paste ${scanType === "sms" ? "a text message" : scanType === "review" ? "a review" : "an email"}…`;
  $("manual-scan").textContent = `Scan ${scanType === "sms" ? "SMS" : scanType === "url" ? "URL" : scanType}`;
  $("manual-result").hidden = true;
  $("manual-error").hidden = true;
}));

$("manual-scan").addEventListener("click", async () => {
  const text = $("manual-input").value.trim();
  $("manual-error").hidden = true;
  if (text.length < (scanType === "review" ? 5 : 3)) {
    $("manual-error").textContent = "Add some content to scan first.";
    $("manual-error").hidden = false;
    return;
  }
  manualBusy = true;
  manualWaking = false;
  $("manual-scan").disabled = true;
  document.querySelectorAll(".tab").forEach(button => { button.disabled = true; });
  $("manual-loading").hidden = false;
  $("manual-loading-text").textContent = "Scanning…";
  $("manual-result").hidden = true;
  status();
  const timer = setTimeout(() => {
    manualWaking = true;
    $("manual-loading-text").textContent = "Waking up scanner… Your scan will continue shortly.";
    status();
  }, 3500);
  try {
    manualUrl = scanType === "url" ? normalizeUrl(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `https://${text}`) : "";
    const response = await send(manualUrl ? { type: "SCAN_URL_SILENT", url: manualUrl } : { type: "SCAN_TEXT", scanType, text });
    manualResult = manualUrl ? response : response?.data;
    if (!manualResult?.risk_level) throw new Error();
    render("manual", manualResult);
    currentState = currentState === "error" ? "ready" : currentState;
    await loadLists();
  } catch {
    $("manual-error").textContent = "We couldn't finish this scan. Check your input and connection, then try again.";
    $("manual-error").hidden = false;
  } finally {
    clearTimeout(timer);
    manualBusy = false;
    $("manual-scan").disabled = false;
    document.querySelectorAll(".tab").forEach(button => { button.disabled = false; });
    $("manual-loading").hidden = true;
    status();
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && tab && changes[String(tab.id)]) renderCurrent(changes[String(tab.id)].newValue);
  if (area === "local") void loadLists();
});

try {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  $("current-url").textContent = safeDomain(tab?.url || "") || "Browser page";
  $("current-url").title = tab?.url || "";
  if (normalizeCurrent()) {
    const result = await send({ type: "GET_CURRENT_SCAN", tabId: tab.id });
    renderCurrent(result);
    if (!result) $("rescan").click();
  } else {
    renderCurrent(null);
    $("rescan").disabled = true;
    $("current-empty").textContent = "Open a website to check it. You can still scan content below.";
  }
  await loadLists();
} catch {
  renderCurrent(null);
}
