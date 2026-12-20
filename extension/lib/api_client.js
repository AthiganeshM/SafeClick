/**
 * Backend API client for the SafeClick Chrome Extension with automatic timeout
 * and offline fallback to local domain verification.
 */

import { evaluateUrlOffline } from "./domain_utils.js";
import { getApiBase, getOrCreateReporterId, getTrustedSnapshot, saveTrustedSnapshot } from "./storage.js";

async function fetchWithTimeout(url, options = {}, timeoutMs = 2500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function checkBackendHealth() {
  const base = await getApiBase();
  try {
    const res = await fetchWithTimeout(`${base}/api/v1/health`, {}, 1800);
    if (!res.ok) return { online: false };
    const data = await res.json();
    return { online: Boolean(data.database_ok), version: data.version || "" };
  } catch {
    return { online: false };
  }
}

export async function syncTrustedBrands() {
  const base = await getApiBase();
  try {
    const res = await fetchWithTimeout(`${base}/api/v1/trusted-domains`, {}, 2500);
    if (!res.ok) return false;
    const data = await res.json();
    if (Array.isArray(data.items) && data.items.length > 0) {
      await saveTrustedSnapshot(
        data.items.map((b) => ({
          company_name: b.company_name,
          registered_domain: b.registered_domain,
          aliases: b.aliases || [],
          official_report_url: b.official_report_url || null
        }))
      );
      return true;
    }
  } catch {
    // Offline: keep bundled/cached snapshot
  }
  return false;
}

export async function fetchDnrBlocklist() {
  const base = await getApiBase();
  try {
    const res = await fetchWithTimeout(`${base}/api/v1/blocklist/dnr`, {}, 2500);
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data.items) ? data.items : [];
  } catch {
    return [];
  }
}

export async function scanUrlWithFallback(rawUrl, source = "manual_scan") {
  const base = await getApiBase();
  try {
    const res = await fetchWithTimeout(`${base}/api/v1/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl, source })
    });
    const data = await res.json();
    if (res.ok) {
      return { ...data, offline_mode: false };
    }
    // Validation error from backend (4xx) — surface it directly
    if (res.status >= 400 && res.status < 500) {
      throw new Error(data.detail || "Invalid URL.");
    }
  } catch (err) {
    if (err instanceof Error && err.name !== "AbortError" && err.name !== "TypeError") {
      throw err;
    }
    // Network/timeout/offline -> fall back cleanly to local check
  }

  const brands = await getTrustedSnapshot();
  return evaluateUrlOffline(rawUrl, brands);
}

export async function submitCommunityReport(url, category, evidenceNote) {
  const base = await getApiBase();
  const reporterId = await getOrCreateReporterId();
  const res = await fetchWithTimeout(
    `${base}/api/v1/reports`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url,
        category,
        evidence_note: evidenceNote || null,
        client_reporter_id: reporterId
      })
    },
    4000
  );
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.detail || "Could not submit report.");
  }
  return data;
}
