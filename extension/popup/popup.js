/* SafeClick Extension Popup (strictly XSS-safe: uses textContent/DOM nodes only). */

import {
  checkBackendHealth,
  scanUrlWithFallback,
  submitCommunityReport
} from "../lib/api_client.js";
import { isSafeWebUrl, isScannableHttpUrl } from "../lib/domain_utils.js";
import {
  getApiBase,
  getRedirectGuardEnabled,
  setRedirectGuardEnabled
} from "../lib/storage.js";

const VERDICT_LABELS = {
  trusted_official: "Official Domain",
  benign: "Reviewed Benign",
  unknown: "Unknown Site",
  suspected: "Suspected Risk",
  verified: "Verified Threat",
  confirmed: "Confirmed Threat"
};

let currentScannedUrl = "";

function scoreColor(score, verdict) {
  if (verdict === "trusted_official" || verdict === "benign") return "#22c55e";
  if (score >= 80 || verdict === "confirmed" || verdict === "verified") return "#ef4444";
  if (score >= 50) return "#f59e0b";
  if (score >= 25) return "#38bdf8";
  return "#64748b";
}

function showAlert(el, kind, message) {
  el.className = `alert ${kind}`;
  el.textContent = message;
  el.classList.remove("hidden");
}

function hideAlert(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function renderResult(data) {
  const card = document.getElementById("result-card");
  const badge = document.getElementById("verdict-badge");
  const domainTitle = document.getElementById("domain-title");
  const riskScore = document.getElementById("risk-score");
  const barFill = document.getElementById("bar-fill");
  const explanation = document.getElementById("explanation");
  const metaBrand = document.getElementById("meta-brand");
  const metaAction = document.getElementById("meta-action");
  const listEl = document.getElementById("indicators-list");
  const officialLink = document.getElementById("official-report-link");
  const modeNote = document.getElementById("mode-note");

  currentScannedUrl = data.normalized_url;

  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
  domainTitle.textContent = data.registered_domain;
  riskScore.textContent = String(data.risk_score);
  barFill.style.width = `${Math.min(100, Math.max(0, data.risk_score))}%`;
  barFill.style.background = scoreColor(data.risk_score, data.verdict_status);
  explanation.textContent = data.explanation;

  metaBrand.textContent = data.matched_brand ? data.matched_brand.company_name : "None";
  metaAction.textContent = data.recommended_action;

  listEl.replaceChildren();
  if (!data.indicators || data.indicators.length === 0) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = "No suspicious indicators found.";
    listEl.appendChild(li);
  } else {
    for (const ind of data.indicators) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${ind.severity}`;
      li.textContent = `[+${ind.points}] ${ind.message}`;
      listEl.appendChild(li);
    }
  }

  if (data.official_report_channel && isSafeWebUrl(data.official_report_channel) && !data.is_official) {
    officialLink.href = data.official_report_channel;
    officialLink.classList.remove("hidden");
  } else {
    officialLink.classList.add("hidden");
  }

  modeNote.textContent = data.offline_mode
    ? "Offline local check (backend unreachable — start uvicorn for full DB checks)."
    : "Live backend check • DNS/HTTPS do not prove ownership.";

  card.classList.remove("hidden");
}

async function runScan(rawUrl) {
  const errBox = document.getElementById("error-box");
  const card = document.getElementById("result-card");
  const btn = document.getElementById("scan-btn");

  hideAlert(errBox);
  btn.disabled = true;
  btn.textContent = "…";

  try {
    const result = await scanUrlWithFallback(rawUrl, "manual_scan");
    renderResult(result);
  } catch (err) {
    card.classList.add("hidden");
    showAlert(errBox, "error", err instanceof Error ? err.message : "Could not scan URL.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan";
  }
}

async function init() {
  const statusDot = document.getElementById("status-dot");
  const guardToggle = document.getElementById("redirect-guard-toggle");
  const urlInput = document.getElementById("url-input");

  guardToggle.checked = await getRedirectGuardEnabled();
  guardToggle.addEventListener("change", () => {
    setRedirectGuardEnabled(guardToggle.checked);
  });

  document.getElementById("open-email-btn").addEventListener("click", async () => {
    const base = await getApiBase();
    chrome.tabs.create({ url: `${base}/#email` });
  });

  document.getElementById("open-webapp-btn").addEventListener("click", async () => {
    const base = await getApiBase();
    chrome.tabs.create({ url: `${base}/` });
  });

  const health = await checkBackendHealth();
  if (health.online) {
    statusDot.textContent = `● API Online v${health.version}`;
    statusDot.className = "status-pill online";
  } else {
    statusDot.textContent = "● Offline Mode";
    statusDot.className = "status-pill offline";
  }

  // Auto-scan the active tab URL when popup opens (using activeTab permission)
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.url && isScannableHttpUrl(tab.url)) {
      urlInput.value = tab.url;
      await runScan(tab.url);
    } else {
      showAlert(
        document.getElementById("error-box"),
        "info",
        "Paste any http:// or https:// URL above to scan it."
      );
    }
  } catch {
    // User can still paste URL manually
  }
}

document.getElementById("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = document.getElementById("url-input").value.trim();
  if (value) runScan(value);
});

document.getElementById("toggle-report-btn").addEventListener("click", () => {
  document.getElementById("report-panel").classList.toggle("hidden");
});

document.getElementById("report-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const feedback = document.getElementById("report-feedback");
  const btn = document.getElementById("submit-report-btn");
  const target = currentScannedUrl || document.getElementById("url-input").value.trim();
  const category = document.getElementById("report-category").value;
  const note = document.getElementById("report-note").value.trim();

  hideAlert(feedback);
  btn.disabled = true;

  try {
    const res = await submitCommunityReport(target, category, note);
    showAlert(
      feedback,
      res.duplicate ? "info" : "success",
      `${res.message} (#${res.report_id}, ${res.report_status})`
    );
  } catch (err) {
    showAlert(
      feedback,
      "error",
      err instanceof Error ? err.message : "Could not send report (is backend running?)."
    );
  } finally {
    btn.disabled = false;
  }
});

init();
