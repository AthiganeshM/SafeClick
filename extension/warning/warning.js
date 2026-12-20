/* SafeClick redirect warning interstitial (strictly XSS-safe: textContent only). */

import { isSafeWebUrl } from "../lib/domain_utils.js";
import { allowDomainTemporarily } from "../lib/storage.js";

const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("target") || "";
const fromDomain = params.get("from") || "Previous page";
const destDomain = params.get("domain") || "Unknown destination";
const verdict = params.get("verdict") || "suspected";
const score = params.get("score") || "0";
const explanation = params.get("explanation") || "Unexpected or suspicious destination detected.";
const reportChannel = params.get("report") || "";

document.getElementById("verdict-pill").textContent = verdict.replaceAll("_", " ");
document.getElementById("explanation").textContent = explanation;
document.getElementById("from-domain").textContent = fromDomain;
document.getElementById("to-domain").textContent = destDomain;
document.getElementById("score").textContent = `${score} / 100`;
document.getElementById("target-url").textContent = isSafeWebUrl(targetUrl) ? targetUrl : "(invalid URL blocked)";

const reportLink = document.getElementById("official-report-link");
if (reportChannel && isSafeWebUrl(reportChannel)) {
  reportLink.href = reportChannel;
  reportLink.classList.remove("hidden");
}

document.getElementById("back-btn").addEventListener("click", () => {
  if (window.history.length > 2) {
    window.history.go(-2);
  } else {
    window.close();
  }
});

document.getElementById("continue-btn").addEventListener("click", async () => {
  if (!isSafeWebUrl(targetUrl)) return;
  await allowDomainTemporarily(destDomain);
  window.location.href = targetUrl;
});
