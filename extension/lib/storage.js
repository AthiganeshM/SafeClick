/**
 * Safe chrome.storage.local wrapper for SafeClick MV3 extension.
 * Stores settings, cached trusted domains, anonymous reporter ID, and
 * temporary redirect-warning bypasses. Never stores passwords or cookies.
 */

export const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const REDIRECT_BYPASS_TTL_MS = 5 * 60 * 1000;

export async function getApiBase() {
  const res = await chrome.storage.local.get(["safeclick_api_base"]);
  return res.safeclick_api_base || DEFAULT_API_BASE;
}

export async function getRedirectGuardEnabled() {
  const res = await chrome.storage.local.get(["safeclick_redirect_guard"]);
  return res.safeclick_redirect_guard !== false; // enabled by default
}

export async function setRedirectGuardEnabled(enabled) {
  await chrome.storage.local.set({ safeclick_redirect_guard: Boolean(enabled) });
}

export async function getOrCreateReporterId() {
  const res = await chrome.storage.local.get(["safeclick_reporter_id"]);
  if (res.safeclick_reporter_id) return res.safeclick_reporter_id;
  const rand = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`;
  const id = `ext-${rand}`;
  await chrome.storage.local.set({ safeclick_reporter_id: id });
  return id;
}

export async function getTrustedSnapshot() {
  const res = await chrome.storage.local.get(["safeclick_trusted_brands"]);
  if (Array.isArray(res.safeclick_trusted_brands) && res.safeclick_trusted_brands.length > 0) {
    return res.safeclick_trusted_brands;
  }
  const snapshotUrl = chrome.runtime.getURL("data/trusted_snapshot.json");
  const snapRes = await fetch(snapshotUrl);
  const items = await snapRes.json();
  await chrome.storage.local.set({ safeclick_trusted_brands: items });
  return items;
}

export async function saveTrustedSnapshot(items) {
  if (Array.isArray(items) && items.length > 0) {
    await chrome.storage.local.set({ safeclick_trusted_brands: items });
  }
}

export async function allowDomainTemporarily(domain) {
  const clean = String(domain || "").toLowerCase();
  if (!clean) return;
  const res = await chrome.storage.local.get(["safeclick_bypass_domains"]);
  const map = res.safeclick_bypass_domains || {};
  const now = Date.now();
  // Prune expired entries
  for (const key of Object.keys(map)) {
    if (map[key] <= now) delete map[key];
  }
  map[clean] = now + REDIRECT_BYPASS_TTL_MS;
  await chrome.storage.local.set({ safeclick_bypass_domains: map });
}

export async function isDomainTemporarilyAllowed(domain) {
  const clean = String(domain || "").toLowerCase();
  if (!clean) return false;
  const res = await chrome.storage.local.get(["safeclick_bypass_domains"]);
  const map = res.safeclick_bypass_domains || {};
  const expiresAt = map[clean];
  return Boolean(expiresAt && expiresAt > Date.now());
}

export async function setLastTabDomain(tabId, domain) {
  const res = await chrome.storage.local.get(["safeclick_tab_domains"]);
  const map = res.safeclick_tab_domains || {};
  map[String(tabId)] = domain;
  await chrome.storage.local.set({ safeclick_tab_domains: map });
}

export async function getLastTabDomain(tabId) {
  const res = await chrome.storage.local.get(["safeclick_tab_domains"]);
  const map = res.safeclick_tab_domains || {};
  return map[String(tabId)] || null;
}

export async function deleteLastTabDomain(tabId) {
  const res = await chrome.storage.local.get(["safeclick_tab_domains"]);
  const map = res.safeclick_tab_domains || {};
  delete map[String(tabId)];
  await chrome.storage.local.set({ safeclick_tab_domains: map });
}
