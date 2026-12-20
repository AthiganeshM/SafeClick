/**
 * SafeClick Manifest V3 background service worker.
 *
 * - Syncs verified official domains and DNR block rules (verified/confirmed threats only).
 * - Updates the toolbar icon badge with honest risk status.
 * - Watches top-level cross-domain redirects via webNavigation and opens warning.html
 *   when a destination looks risky (unless temporarily allowed by the user).
 * - Never keeps critical state only in memory (MV3 service workers sleep when idle).
 */

import { fetchDnrBlocklist, scanUrlWithFallback, syncTrustedBrands } from "../lib/api_client.js";
import { extractRegisteredDomain, isScannableHttpUrl } from "../lib/domain_utils.js";
import {
  deleteLastTabDomain,
  getLastTabDomain,
  getRedirectGuardEnabled,
  isDomainTemporarilyAllowed,
  setLastTabDomain
} from "../lib/storage.js";

const IGNORED_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const DNR_RULE_ID_BASE = 1000;
const MAX_DNR_RULES = 100;

async function syncDnrBlockRules() {
  try {
    const items = await fetchDnrBlocklist();
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing
      .map((r) => r.id)
      .filter((id) => id >= DNR_RULE_ID_BASE && id < DNR_RULE_ID_BASE + MAX_DNR_RULES);

    const addRules = items.slice(0, MAX_DNR_RULES).map((item, idx) => {
      const domain = String(item.registered_domain || "").toLowerCase().trim();
      return {
        id: DNR_RULE_ID_BASE + idx,
        priority: 1,
        action: { type: "block" },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: ["main_frame"]
        }
      };
    }).filter((rule) => rule.condition.urlFilter !== "||^");

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  } catch {
    // Non-fatal: offline fallback remains active
  }
}

function updateBadge(tabId, result) {
  let text = "";
  let color = "#64748b";

  if (result.verdict_status === "trusted_official" || result.verdict_status === "benign") {
    text = "OK";
    color = "#16a34a";
  } else if (result.verdict_status === "confirmed" || result.verdict_status === "verified") {
    text = "!";
    color = "#dc2626";
  } else if (result.recommended_action === "warn") {
    text = "!";
    color = "#d97706";
  } else if (result.recommended_action === "info") {
    text = "?";
    color = "#0284c7";
  }

  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

function buildWarningPageUrl(targetUrl, fromDomain, result) {
  const params = new URLSearchParams({
    target: targetUrl,
    from: fromDomain || "",
    domain: result.registered_domain || "",
    verdict: result.verdict_status || "suspected",
    score: String(result.risk_score ?? 0),
    explanation: result.explanation || "Suspicious destination detected.",
    report: result.official_report_channel || ""
  });
  return `${chrome.runtime.getURL("warning/warning.html")}?${params.toString()}`;
}

chrome.runtime.onInstalled.addListener(() => {
  syncTrustedBrands();
  syncDnrBlockRules();
});

chrome.runtime.onStartup.addListener(() => {
  syncTrustedBrands();
  syncDnrBlockRules();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  deleteLastTabDomain(tabId);
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!isScannableHttpUrl(details.url)) return;

  let parsed;
  try {
    parsed = new URL(details.url);
  } catch {
    return;
  }

  if (IGNORED_HOSTS.has(parsed.hostname.toLowerCase())) {
    chrome.action.setBadgeText({ tabId: details.tabId, text: "" }).catch(() => {});
    return;
  }

  const { registeredDomain } = extractRegisteredDomain(parsed.hostname);
  const previousDomain = await getLastTabDomain(details.tabId);
  await setLastTabDomain(details.tabId, registeredDomain);

  let result;
  try {
    result = await scanUrlWithFallback(details.url, "redirect_check");
  } catch {
    return;
  }

  updateBadge(details.tabId, result);

  const guardEnabled = await getRedirectGuardEnabled();
  if (!guardEnabled) return;

  const isCrossDomain = Boolean(previousDomain && previousDomain !== registeredDomain);
  const isServerRedirect = Array.isArray(details.transitionQualifiers)
    && details.transitionQualifiers.includes("server_redirect");

  const shouldWarn =
    (result.recommended_action === "warn" || result.recommended_action === "block")
    && (isCrossDomain || isServerRedirect || result.verdict_status === "confirmed" || result.verdict_status === "verified");

  if (!shouldWarn) return;

  const allowed = await isDomainTemporarilyAllowed(registeredDomain);
  if (allowed) return;

  const warningUrl = buildWarningPageUrl(details.url, previousDomain, result);
  chrome.tabs.update(details.tabId, { url: warningUrl }).catch(() => {});
});
