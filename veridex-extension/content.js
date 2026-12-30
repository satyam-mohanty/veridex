function riskTitle(risk) {
  return ["CRITICAL", "HIGH", "PHISHING", "MALWARE"].includes(risk) ? "Possible scam" :
    ["MEDIUM", "MODERATE", "SUSPICIOUS"].includes(risk) ? "Check this message" : "No warning signs";
}

function displayReason(reason) {
  return /training|model|signature|template/i.test(reason)
    ? "Something looks unusual. Check the sender and links before responding."
    : reason;
}

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

let activeTooltip = null;

function closeActiveTooltip() {
  if (activeTooltip) { activeTooltip.remove(); activeTooltip = null; }
}

document.addEventListener("click", (e) => {
  if (activeTooltip && !activeTooltip.contains(e.target)) closeActiveTooltip();
}, true);

function createBadge(scanResult, emailText) {
  const risk       = (scanResult.risk_level  || "LOW").toUpperCase();
  const confidence = Math.round((scanResult.confidence || 0) * 100);
  const reasons    = (scanResult.reasons || []).slice(0, 3);
  const label      = scanResult.label || "legitimate";

  let dotColor, pillText, pillClass;
  if (risk === "CRITICAL" || risk === "HIGH") {
    dotColor = "#ef4444"; pillText = "Possible scam"; pillClass = "ps-pill--danger";
  } else if (risk === "MEDIUM") {
    dotColor = "#f59e0b"; pillText = "Check message";    pillClass = "ps-pill--warn";
  } else {
    dotColor = "#22c55e"; pillText = "No warning signs";        pillClass = "ps-pill--safe";
  }

  const pill = document.createElement("button");
  pill.className = `ps-pill ${pillClass}`;
  const categories = { promotional: "Promotional", transactional: "Transactional", banking: "Banking", general: "Message", spam: "Unwanted mail" };
  if (!["HIGH", "CRITICAL", "PHISHING", "MALWARE"].includes(risk) && scanResult.category) {
    pillText = categories[scanResult.category] || "Message";
    dotColor = "#64748b";
    pillClass = "ps-pill--neutral";
  }
  pill.setAttribute("data-veridex-badge", "true");
  pill.title = `Veridex — ${risk}`;
  pill.innerHTML =
    `<span class="ps-dot" style="background:${dotColor}"></span>` +
    `<span class="ps-pill-text">${pillText}</span>`;

  pill.addEventListener("click", (e) => {
    e.stopPropagation();
    if (activeTooltip) { closeActiveTooltip(); return; }

    const tip = document.createElement("div");
    tip.className = "ps-tooltip";
    activeTooltip = tip;

    const hdr = document.createElement("div");
    hdr.className = "ps-tooltip-header";
    hdr.innerHTML =
      `<span class="ps-tooltip-dot" style="background:${dotColor}"></span>` +
      `<span class="ps-tooltip-risk">${risk === "HIGH" || risk === "CRITICAL" ? "Possible scam" : ({ promotional: "Promotional", transactional: "Transactional", banking: "Banking", general: "Message", spam: "Unwanted mail" }[scanResult.category] || riskTitle(risk))}</span>` +
      `<span class="ps-tooltip-conf">${scanResult.category && risk === "LOW" ? "Email type" : `${confidence}% confidence`}</span>`;
    tip.appendChild(hdr);

    if (reasons.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "ps-tooltip-reasons";
      reasons.forEach(r => {
        const li = document.createElement("li");
        li.textContent = displayReason(r);
        ul.appendChild(li);
      });
      tip.appendChild(ul);
    } else {
      const p = document.createElement("p");
      p.className = "ps-tooltip-none";
      p.textContent = label === "legitimate"
        ? "No suspicious signals detected."
        : "Phishing patterns detected.";
      tip.appendChild(p);
    }

    if (risk === "HIGH" || risk === "CRITICAL") {
      const btn = document.createElement("button");
      btn.className = "ps-mark-safe-btn";
      btn.textContent = "Mark as Safe";
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (!isContextAlive()) return;
        chrome.runtime.sendMessage({
          type: "REPORT_SAFE",
          text: emailText,
          inputType: "email"
        });
        btn.textContent = "✓ Marked as Safe";
        btn.disabled = true;
        btn.style.opacity = "0.5";
      });
      tip.appendChild(btn);
    }

    const r = pill.getBoundingClientRect();
    tip.style.position = "fixed";
    tip.style.top      = (r.bottom + 6) + "px";
    tip.style.left     = r.left + "px";
    document.body.appendChild(tip);
  });

  return pill;
}

function findInjectionTarget(bodyContainer) {
  let el = bodyContainer;
  for (let i = 0; i < 20; i++) {
    if (!el || !el.parentElement) break;
    el = el.parentElement;
    if (el.classList.contains("adn") || el.classList.contains("gs")) {
      const ha = el.querySelector(".ha");
      if (ha) return ha;
    }
  }
  const haList = document.querySelectorAll(".ha");
  for (const ha of haList) {
    if (ha.offsetParent !== null) return ha;
  }
  return null;
}

function injectBadge(bodyContainer, emailText, scanResult) {
  if (bodyContainer.dataset.veridexScanned === "true") return;
  bodyContainer.dataset.veridexScanned = "true";

  const target = findInjectionTarget(bodyContainer);

  if (target && injectedHeaders.has(target)) return;
  if (target) injectedHeaders.add(target);

  const badge  = createBadge(scanResult, emailText);

  if (target) {
    badge.style.marginLeft  = "8px";
    badge.style.display     = "inline-flex";
    badge.style.verticalAlign = "middle";
    const aJ = target.querySelector(".aJ");
    if (aJ && aJ.nextSibling) {
      target.insertBefore(badge, aJ.nextSibling);
    } else {
      target.appendChild(badge);
    }
  } else {
    bodyContainer.parentNode.insertBefore(badge, bodyContainer);
  }
}

const scannedNodes = new WeakSet();
const dangerousEmails = new WeakMap();

function isContextAlive() {
  try {
    return !!(chrome.runtime && chrome.runtime.id);
  } catch (_) {
    return false;
  }
}

function scanContainer(container) {
  if (!isContextAlive()) return;

  if (scannedNodes.has(container)) return;
  if (container.dataset.phishshieldScanned === "true" ||
      container.dataset.phishshieldScanned === "pending") return;

  if (container.closest(".M9") || container.closest("[role='dialog']")) return;

  const text = container.innerText.trim();
  if (text.length < 20) return;
  if (text.length > 20000) return;

  container.dataset.veridexScanned = "pending";
  scannedNodes.add(container);


  let scanTimeout;
  const p = new Promise((resolve, reject) => {
    if (!isContextAlive()) { reject(new Error("Context invalidated")); return; }
    try {
  const messageRoot = container.closest(".adn, .gs, [role='listitem']") || container.parentElement;
  const sender = messageRoot?.querySelector("[email]")?.getAttribute("email") || "";
  const subject = document.querySelector("h2.hP")?.textContent?.trim() || "";
  const links = [...new Set(Array.from(container.querySelectorAll("a[href]")).map(a => a.href).filter(url => /^https?:/.test(url)))].slice(0, 20);
      chrome.runtime.sendMessage(
        { type: "SCAN_TEXT", text: text, scanType: "email", includeExplanation: false, sender, subject, links },
        (resp) => {
          if (chrome.runtime.lastError) {
            reject(new Error(chrome.runtime.lastError.message));
          } else {
            resolve(resp);
          }
        }
      );
    } catch (e) {
      reject(e);
    }
    scanTimeout = setTimeout(() => reject(new Error("Timeout")), 55000);
  });

  p.then((resp) => {
    delete container.dataset.veridexScanned;
    if (!resp || !resp.success) {
      console.warn("[Veridex] Bad response:", resp);
      scannedNodes.delete(container);
      return;
    }
    if (["HIGH", "CRITICAL", "PHISHING", "MALWARE"].includes(resp.data.risk_level)) dangerousEmails.set(container, resp.data);
    else dangerousEmails.delete(container);
    injectBadge(container, text, resp.data);
  }).catch((err) => {
    delete container.dataset.veridexScanned;
    scannedNodes.delete(container);
  }).finally(() => clearTimeout(scanTimeout));
}

const GMAIL_BODY_SELECTORS = [".a3s"];

const injectedHeaders = new WeakSet();

function sweepGmail() {
  document.querySelectorAll(".a3s").forEach((el) => {
    if (el.offsetParent !== null) scanContainer(el);
  });
}

function sweepOutlook() {
  document.querySelectorAll('[role="document"], .allowTextSelection').forEach((el) => {
    if (el.offsetParent !== null) scanContainer(el);
  });
}

let scanQueue = [];
let scanQueueTimer = null;

function processScanQueue() {
  if (scanQueue.length === 0) {
    scanQueueTimer = null;
    return;
  }
  const batch = scanQueue.splice(0, 3);
  batch.forEach(job => job());
  if (scanQueue.length > 0) {
    scanQueueTimer = setTimeout(processScanQueue, 100);
  } else {
    scanQueueTimer = null;
  }
}

function enqueueScan(job) {
  scanQueue.push(job);
  if (!scanQueueTimer) {
    scanQueueTimer = setTimeout(processScanQueue, 100);
  }
}

const globalScannedUrls = new Set();
const urlResultCache = {};

function injectLinkIcon(a, result) {
  const risk = (result.risk_level || "LOW").toUpperCase();
  const confidence = Math.round((result.confidence || 0) * 100);
  const reasons = (result.reasons || []).slice(0, 2);
  const redirectCount = result.redirect_count || 0;
  const finalUrlSafe = result.final_url_safe !== undefined ? result.final_url_safe : (risk === "LOW" || risk === "SAFE");
  const redirectChain = result.redirect_chain || [];

  if (!isContentLink(a)) return;
  if (a.nextElementSibling?.classList.contains("veridex-link-icon") || a.querySelector("h3")?.querySelector?.(".veridex-link-icon")) return;
  const dangerous = ["HIGH", "CRITICAL", "PHISHING", "MALWARE"].includes(risk);
  const safe = ["LOW", "SAFE"].includes(risk);
  const known = safe || dangerous || ["MEDIUM", "MODERATE", "SUSPICIOUS"].includes(risk);
  const color = safe ? "#22c55e" : dangerous ? "#ef4444" : known ? "#f59e0b" : "#9ca3af";
  const span = document.createElement("span");
  span.className = `veridex-link-icon ${safe ? "veridex-link-safe" : dangerous ? "veridex-link-danger" : "veridex-link-caution"}`;
  const caption = safe ? "Low risk" : dangerous ? "High risk" : known ? "Caution" : "Not checked";
  span.textContent = `${safe ? "✓" : known ? "!" : "?"}${redirectCount ? ` ${redirectCount}` : ""}`;
  span.title = `Veridex: ${caption}. ${redirectCount} redirect${redirectCount === 1 ? "" : "s"}. Click for details.`;
  span.setAttribute("role", "button");
  span.setAttribute("tabindex", "0");
  span.setAttribute("aria-label", span.title);
  span.style.cssText = `all: initial !important; display: inline-flex !important; position: relative !important; vertical-align: middle !important; align-items: center !important; justify-content: center !important; margin: 0 0 0 6px !important; padding: 0 4px !important; min-width: 18px !important; height: 18px !important; border: 1px solid ${color} !important; border-radius: 9px !important; background: transparent !important; color: ${color} !important; cursor: pointer !important; transform: none !important; rotate: none !important; scale: none !important; translate: none !important; direction: ltr !important; writing-mode: horizontal-tb !important; animation: none !important; transition: none !important;`;
  const glyph = document.createElement("span");
  glyph.style.cssText = "all: initial; color: inherit; font: 600 11px/1 system-ui, sans-serif; direction: ltr; writing-mode: horizontal-tb; user-select: none;";
  glyph.textContent = span.textContent;
  glyph.setAttribute("aria-hidden", "true");
  span.textContent = "";
  span.attachShadow({ mode: "open" }).appendChild(glyph);
  span.addEventListener("keydown", event => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); span.click(); }
  });

  span.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (activeTooltip) closeActiveTooltip();

    const tip = document.createElement("div");
    tip.className = "veridex-link-tooltip";
    activeTooltip = tip;

    const hdr = document.createElement("div");
    hdr.className = "veridex-link-tooltip-header";
    hdr.innerHTML = `<span style="color:${color}">${caption}</span><span style="font-weight:normal;color:#9ca3af">${result.user_override ? "Marked safe by you" : `${confidence}% confidence`}</span>`;
    tip.appendChild(hdr);

    {
      const rDiv = document.createElement("div");
      rDiv.className = "veridex-link-tooltip-redirects";
      rDiv.innerHTML = `<span style="font-weight:600;color:${finalUrlSafe ? '#22c55e' : '#ef4444'}">${redirectCount} redirect${redirectCount > 1 ? 's' : ''}</span>` +
        `<span style="color:#9ca3af;margin-left:6px">→ destination ${finalUrlSafe ? 'looks low risk' : 'needs checking'}</span>`;
      tip.appendChild(rDiv);

      if (redirectChain.length > 0) {
        const chainDiv = document.createElement("div");
        chainDiv.className = "veridex-link-tooltip-chain";
        redirectChain.forEach((url, i) => {
          const row = document.createElement("div");
          row.className = "veridex-chain-row";
          const isLast = i === redirectChain.length - 1;
          const marker = document.createElement("span");
          marker.style.color = isLast ? (finalUrlSafe ? "#22c55e" : "#ef4444") : "#9ca3af";
          marker.textContent = i === 0 ? "●" : "→";
          const address = document.createElement("span");
          address.className = "veridex-chain-url";
          address.title = url;
          address.textContent = url.length > 50 ? url.substring(0, 47) + "..." : url;
          row.append(marker, document.createTextNode(" "), address);
          chainDiv.appendChild(row);
        });
        tip.appendChild(chainDiv);
      }
    }

    if (reasons.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "veridex-link-tooltip-reasons";
      reasons.forEach(r => {
        const li = document.createElement("li");
        li.textContent = displayReason(r);
        ul.appendChild(li);
      });
      tip.appendChild(ul);
    } else if (redirectCount === 0) {
      const p = document.createElement("div");
      p.style.fontSize = "11px";
      p.style.color = "#9ca3af";
      p.textContent = "No specific reasons provided.";
      tip.appendChild(p);
    }

    const r = span.getBoundingClientRect();
    tip.style.top = (r.bottom + 4) + "px";
    tip.style.left = Math.max(8, Math.min(r.left, window.innerWidth - 340)) + "px";
    document.body.appendChild(tip);
  });

  const heading = a.querySelector("h3");
  if (heading) {
    heading.appendChild(span);
  } else if (a.nextSibling) {
    a.parentNode.insertBefore(span, a.nextSibling);
  } else {
    a.parentNode.appendChild(span);
  }
}

function isContentLink(a) {
  if (!a || !a.isConnected || !a.getClientRects().length || !a.textContent.trim()) return false;
  if (a.closest('nav, header, footer, [role="navigation"], [role="button"], [contenteditable="true"]')) return false;
  try {
    const url = new URL(a.href);
    if (!["http:", "https:"].includes(url.protocol) || url.hostname === location.hostname) return false;
    if (["localhost", "127.0.0.1"].includes(url.hostname)) return false;
  } catch { return false; }
  return !!a.closest('.a3s, [role="document"], .allowTextSelection, .message-in') ||
    (!!a.closest("#search") && !!a.querySelector("h3"));
}

function scanGlobalLinks() {
  const links = Array.from(document.querySelectorAll('.a3s a[href], [role="document"] a[href], .allowTextSelection a[href], .message-in a[href], #search a[href]'))
    .filter(a => !a.dataset.veridexScanned && isContentLink(a));

  if (links.length === 0) return;

  const linkNodesByUrl = {};
  const newUrlsThisSweep = new Set();

  for (const a of links) {
    const url = a.href;
    if (!linkNodesByUrl[url]) linkNodesByUrl[url] = [];
    linkNodesByUrl[url].push(a);

    if (urlResultCache[url]) {
      a.dataset.veridexScanned = "true";
      injectLinkIcon(a, urlResultCache[url]);
      continue;
    }

    if (!globalScannedUrls.has(url) && newUrlsThisSweep.size < 20) {
      newUrlsThisSweep.add(url);
      globalScannedUrls.add(url);
    } else if (globalScannedUrls.has(url) && !newUrlsThisSweep.has(url)) {
      a.dataset.veridexScanned = "pending";
    }
  }

  newUrlsThisSweep.forEach(url => {
    if (linkNodesByUrl[url]) {
      linkNodesByUrl[url].forEach(a => {
        if (a.dataset.veridexScanned !== "true") {
          a.dataset.veridexScanned = "pending";
        }
      });
    }

    enqueueScan(() => {
      if (!isContextAlive()) return;
      chrome.runtime.sendMessage({ type: "SCAN_URL_SILENT", url: url }, (result) => {
        if (!result) return;
        urlResultCache[url] = result;
        document.querySelectorAll('a[href]').forEach(a => {
          if (a.href === url && isContentLink(a) && a.dataset.veridexScanned !== "true") {
            a.dataset.veridexScanned = "true";
            injectLinkIcon(a, result);
          }
        });
      });
    });
  });
}

function injectWABadge(msgContainer, result, fullText) {
  const risk = (result.risk_level || "LOW").toUpperCase();
  const confidence = Math.round((result.confidence || 0) * 100);
  const reasons = (result.reasons || []).slice(0, 3);
  const redirectCount = result.redirect_count || 0;
  const finalUrlSafe = result.final_url_safe !== undefined ? result.final_url_safe : (risk === "LOW" || risk === "SAFE");
  const redirectChain = result.redirect_chain || [];
  
  let dotColor, pillText, pillClass;
  if (redirectCount === 0) {
    if (risk === "CRITICAL" || risk === "HIGH" || risk === "MALWARE" || risk === "PHISHING") {
      pillText = "✗"; pillClass = "veridex-wa-danger"; dotColor = "#ef4444";
    } else if (risk === "MEDIUM" || risk === "MODERATE" || risk === "SUSPICIOUS") {
      pillText = "⚠"; pillClass = "veridex-wa-caution"; dotColor = "#f59e0b";
    } else {
      pillText = "✓"; pillClass = "veridex-wa-safe"; dotColor = "#22c55e";
    }
  } else {
    if (finalUrlSafe) {
      pillText = "✓" + redirectCount; pillClass = "veridex-wa-safe"; dotColor = "#22c55e";
    } else {
      pillText = "✗" + redirectCount; pillClass = "veridex-wa-danger"; dotColor = "#ef4444";
    }
  }
  
  const badge = document.createElement("div");
  const hasPill = redirectCount > 0;
  badge.className = `veridex-wa-badge ${pillClass}${hasPill ? " veridex-wa-badge--pill" : ""}`;
  badge.textContent = pillText;
  
  badge.addEventListener("click", (e) => {
    e.stopPropagation();
    if (activeTooltip) closeActiveTooltip();

    const tip = document.createElement("div");
    tip.className = "ps-tooltip"; 
    activeTooltip = tip;

    const hdr = document.createElement("div");
    hdr.className = "ps-tooltip-header";
    hdr.innerHTML =
      `<span class="ps-tooltip-dot" style="background:${dotColor}"></span>` +
      `<span class="ps-tooltip-risk">${riskTitle(risk)}</span>` +
      `<span class="ps-tooltip-conf">${confidence}% confidence</span>`;
    tip.appendChild(hdr);

    if (redirectCount > 0) {
      const rDiv = document.createElement("div");
      rDiv.style.cssText = "margin-bottom:8px;font-size:12px;";
      rDiv.innerHTML = `<span style="font-weight:600;color:${finalUrlSafe ? '#22c55e' : '#ef4444'}">${redirectCount} redirect${redirectCount > 1 ? 's' : ''}</span>` +
        `<span style="color:#9ca3af;margin-left:6px">→ final URL ${finalUrlSafe ? 'is safe' : 'is NOT safe'}</span>`;
      tip.appendChild(rDiv);

      if (redirectChain.length > 0) {
        const chainDiv = document.createElement("div");
        chainDiv.className = "veridex-link-tooltip-chain";
        redirectChain.forEach((url, i) => {
          const row = document.createElement("div");
          row.className = "veridex-chain-row";
          const isLast = i === redirectChain.length - 1;
          const marker = document.createElement("span");
          marker.style.color = isLast ? (finalUrlSafe ? "#22c55e" : "#ef4444") : "#9ca3af";
          marker.textContent = i === 0 ? "●" : "→";
          const address = document.createElement("span");
          address.className = "veridex-chain-url";
          address.title = url;
          address.textContent = url.length > 40 ? url.substring(0, 37) + "..." : url;
          row.append(marker, document.createTextNode(" "), address);
          chainDiv.appendChild(row);
        });
        tip.appendChild(chainDiv);
      }
    }

    if (reasons.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "ps-tooltip-reasons";
      reasons.forEach(r => {
        const li = document.createElement("li");
        li.textContent = displayReason(r);
        ul.appendChild(li);
      });
      tip.appendChild(ul);
    } else if (redirectCount === 0) {
      const p = document.createElement("p");
      p.className = "ps-tooltip-none";
      p.textContent = "No specific suspicious signals.";
      tip.appendChild(p);
    }

    if (risk === "HIGH" || risk === "CRITICAL" || risk === "PHISHING" || risk === "MALWARE") {
      const btn = document.createElement("button");
      btn.className = "ps-mark-safe-btn";
      btn.textContent = "Mark as Safe";
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (!isContextAlive()) return;
        chrome.runtime.sendMessage({
          type: "REPORT_SAFE",
          text: fullText,
          inputType: "sms"
        });
        btn.textContent = "✓ Marked as Safe";
        btn.disabled = true;
        btn.style.opacity = "0.5";
      });
      tip.appendChild(btn);
    }

    const r = badge.getBoundingClientRect();
    tip.style.position = "fixed";
    tip.style.top      = (r.bottom + 6) + "px";
    tip.style.left     = r.left + "px";
    document.body.appendChild(tip);
  });

  const copyable = msgContainer.querySelector('.selectable-text.copyable-text') || msgContainer.querySelector('.copyable-text');
  if (copyable) {
    let target = copyable;
    if (target.parentNode) {
      target.parentNode.insertBefore(badge, target.nextSibling);
    } else {
      msgContainer.appendChild(badge);
    }
  } else {
    msgContainer.appendChild(badge);
  }
}

function scanWhatsApp() {
  const messages = document.querySelectorAll('div.message-in');
  for (const msg of messages) {
    if (msg.dataset.veridexScanned) continue;
    
    const textEl = msg.querySelector('span.selectable-text.copyable-text, .copyable-text');
    let text = "";
    if (textEl) {
      text = textEl.innerText || textEl.textContent;
    } else {
      text = msg.innerText;
    }
    
    text = text.trim();

    const urlRegex = /(https?:\/\/[^\s]+)/g;
    const urls = text.match(urlRegex) || [];

    if (text.length < 10 || urls.length === 0) {
      msg.dataset.veridexScanned = "true";
      continue;
    }

    msg.dataset.veridexScanned = "pending";
    
    if (!isContextAlive()) return;
    msg.dataset.veridexScanned = "true";
    const uniqueWUrls = [...new Set(urls)];
    uniqueWUrls.forEach(url => {
      enqueueScan(() => {
        if (!isContextAlive()) return;
        chrome.runtime.sendMessage({ type: "SCAN_URL_SILENT", url: url }, (result) => {
          if (!result) return;
          const aTags = Array.from(msg.querySelectorAll('a')).filter(a => a.href === url || a.href + '/' === url || url.startsWith(a.href));
          if (aTags.length > 0) {
            aTags.forEach(a => {
              if (a.dataset.veridexRegexScanned) return;
              a.dataset.veridexRegexScanned = "true";
              a.dataset.veridexScanned = "true";
              injectLinkIcon(a, result);
            });
          }
        });
      });
    });
  }
}


function injectReviewBadge(container, result, text) {
  const isFake = result.label === "fake" || result.risk_level === "HIGH" || result.risk_level === "CRITICAL";
  
  const pillText = isFake ? "Possibly misleading" : "No warning signs";
  const bgColor = isFake ? "#ef4444" : "#22c55e";

  const badge = document.createElement("span");
  badge.setAttribute("data-veridex-review-badge", "true");
  badge.style.display = "inline-flex";
  badge.style.alignItems = "center";
  badge.style.backgroundColor = bgColor;
  badge.style.color = "white";
  badge.style.padding = "2px 8px";
  badge.style.borderRadius = "12px";
  badge.style.fontSize = "12px";
  badge.style.fontWeight = "bold";
  badge.style.marginLeft = "8px";
  badge.style.verticalAlign = "middle";
  badge.style.lineHeight = "1.4";
  badge.title = `Veridex Confidence: ${Math.round(result.confidence * 100)}%`;
  badge.innerHTML = `<span style="margin-right: 4px;">${isFake ? '✗' : '✓'}</span><span>${pillText} review</span>`;

  const profileName = container.querySelector(
    '.a-profile-name, a.a-profile-content, [data-hook="genome-widget"], [itemprop="author"], .yotpo-user-name, p._2sc7ZR, p._2NsDsF'
  );
  if (profileName && !profileName.parentNode.querySelector('[data-veridex-review-badge]')) {
    profileName.parentNode.insertBefore(badge, profileName.nextSibling);
  } else {
    const firstChild = container.firstChild;
    if (firstChild && !container.querySelector('[data-veridex-review-badge]')) {
      container.insertBefore(badge, firstChild.nextSibling);
    }
  }
}

function scanEcommerceReviews() {
  const reviewSelectors = [
    '[data-hook="review"]', 
    '.a-section.review', 
    '[itemprop="review"]',
    '.yotpo-review',
    '.jdgm-rev',
    'div.col._2wzgFH',
    'div.RcXBOT',
    'div.EKr0ww'
  ];
  
  const reviewBlocks = document.querySelectorAll(reviewSelectors.join(', '));

  for (const block of reviewBlocks) {
    if (block.dataset.veridexScanned) continue;
    if (block.querySelector('[data-veridex-review-badge]')) {
      block.dataset.veridexScanned = "true";
      continue;
    }

    const textSelectors = [
      '[data-hook="review-body"]', 
      '.review-text-content', 
      '.review-text', 
      '.reviewText',
      '[itemprop="reviewBody"]',
      '.yotpo-read-more-text',
      '.jdgm-rev__body',
      'div.t-ZTKy',
      'div.ZmyFLE'
    ];
    
    const bodyEl = block.querySelector(textSelectors.join(', ')) || block;
    if (!bodyEl) {
      block.dataset.veridexScanned = "true";
      continue;
    }

    let text = bodyEl.innerText || bodyEl.textContent || "";
    text = text.trim();

    if (text.length < 20) {
      block.dataset.veridexScanned = "true";
      continue;
    }

    block.dataset.veridexScanned = "pending";

    if (!isContextAlive()) return;
    chrome.runtime.sendMessage({ type: "SCAN_TEXT", text: text, scanType: "review" }, (resp) => {
      block.dataset.veridexScanned = "true";
      if (resp && resp.success) {
        injectReviewBadge(block, resp.data, text);
      }
    });
  }
}

function init() {
  const isGmail   = window.location.hostname === "mail.google.com";
  const isOutlook = /outlook\.(live|office)\.com/.test(window.location.hostname) ||
                    window.location.hostname === "outlook.office365.com";
  const isWhatsApp = window.location.hostname === "web.whatsapp.com";

  const runSweep = () => {
    if (isGmail) sweepGmail();
    if (isOutlook) sweepOutlook();
    if (isWhatsApp) scanWhatsApp();
    scanEcommerceReviews();
    scanGlobalLinks();
  };
  let sweepTimer;
  const scheduleSweep = () => {
    if (sweepTimer) return;
    sweepTimer = setTimeout(() => { sweepTimer = null; runSweep(); }, 200);
  };
  const observer = new MutationObserver(records => {
    const externalChange = records.some(record => {
      const target = record.target.nodeType === Node.ELEMENT_NODE ? record.target : record.target.parentElement;
      if (target?.closest('.ps-pill, .ps-tooltip, .veridex-link-icon, .veridex-link-tooltip, [data-veridex-review-badge]')) return false;
      return [...record.addedNodes, ...record.removedNodes].some(node =>
        node.nodeType === Node.ELEMENT_NODE && !node.matches('.ps-pill, .ps-tooltip, .veridex-link-icon, .veridex-link-tooltip, [data-veridex-review-badge]'));
    });
    if (externalChange) scheduleSweep();
  });
  observer.observe(document.body, { childList: true, subtree: true });
  window.addEventListener("hashchange", scheduleSweep);
  window.addEventListener("popstate", scheduleSweep);
  window.addEventListener("scroll", scheduleSweep, { passive: true });
  scheduleSweep();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}

window.addEventListener("click", interceptDangerousLink, true);
window.addEventListener("auxclick", interceptDangerousLink, true);
function interceptDangerousLink(event) {
  if (typeof scanningPaused !== "undefined" && scanningPaused) return;
  if (event.type === "auxclick" && event.button !== 1) return;
  const anchor = event.composedPath().find(node => node?.tagName === "A" && node.href);
  if (!anchor || !/^https?:\/\//i.test(anchor.href)) return;
  const container = anchor.closest('.a3s, [role="document"], .allowTextSelection');
  const linkResult = urlResultCache[anchor.href];
  const result = ["HIGH", "CRITICAL", "PHISHING", "MALWARE"].includes(linkResult?.risk_level) ? linkResult : container && dangerousEmails.get(container);
  if (!result || !isContextAlive()) return;
  event.preventDefault();
  event.stopImmediatePropagation();
  chrome.runtime.sendMessage({ type: "OPEN_LINK_WARNING", url: anchor.href, result }, response => {
    if (chrome.runtime.lastError || !response?.success) {
      const notice = document.createElement("div");
      notice.className = "ps-tooltip";
      notice.textContent = "This link was stopped. Reload the page to check it again.";
      notice.setAttribute("role", "alert");
      document.body.appendChild(notice);
      setTimeout(() => notice.remove(), 6000);
    }
  });
}
