/**
 * Pure client-side Email Phishing (Module 6) and Social Impersonation (Module 7)
 * scanners for SafeClick's GitHub Pages static website.
 *
 * 100% browser-only: zero server uploads, zero inbox access, never executes
 * attachments, and automatically redacts password/OTP values if pasted.
 */

import { evaluateUrlOffline, foldConfusables, levenshteinDistance } from "./domain_utils.js";

const URL_RE = /https?:\/\/[^\s<>'")\]]+/gi;
const HTML_TAG_RE = /<[^>]+>/g;
const SENSITIVE_FIELD_RE =
  /^(\s*(?:password|passcode|passwd|pwd|otp|one[- ]time password|verification code|security code|login code|pin|cvv|secret key|api key|access token)\s*[:=]\s*)(.+)$/gim;
const INLINE_OTP_RE =
  /(\b(?:otp|verification code|one[- ]time password|passcode)\s*(?:is|:|=)\s*)([A-Za-z0-9-]{4,12})\b/gi;

const DANGEROUS_EXT = new Set([
  ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
  ".jse", ".hta", ".lnk", ".msi", ".iso", ".img", ".com", ".pif",
]);
const CAUTION_EXT = new Set([".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".dmg"]);

const URGENCY_PHRASES = [
  "account suspended", "verify within 24", "final warning", "urgent action required",
  "immediately verify", "click immediately", "your account will be closed",
  "unusual sign-in", "reset your password now", "confirm your identity",
  "limited time", "act now",
];
const SPONSORSHIP_PHRASES = [
  "sponsorship", "brand collaboration", "paid partnership", "youtube partner",
  "monetization", "creator program", "media kit", "campaign contract", "ad deal",
];
const FINANCIAL_PHRASES = [
  "wire transfer", "gift card", "crypto wallet", "seed phrase",
  "claim your prize", "invoice attached", "payment failed", "refund pending",
];

const IMPERSONATION_MODIFIERS = new Set([
  "official", "real", "backup", "support", "help", "helpdesk", "giveaway",
  "verify", "verified", "prize", "rewards", "promo", "deals", "collab", "fans", "team",
]);
const SCAM_BIO_PHRASES = [
  "dm for promo", "free giveaway", "claim your prize", "you won",
  "double your money", "guaranteed profit", "crypto investment", "send otp",
  "whatsapp me", "message on telegram", "link in bio to claim",
  "seed phrase", "cashapp", "limited winners",
];

export const INSTAGRAM_REPORT_URL = "https://help.instagram.com/contact/636276399721841";

export function redactSensitiveText(rawText) {
  let count = 0;
  let text = String(rawText || "").replace(SENSITIVE_FIELD_RE, (_m, prefix) => {
    count += 1;
    return `${prefix}[REDACTED BY SAFECLICK]`;
  });
  text = text.replace(INLINE_OTP_RE, (_m, prefix) => {
    count += 1;
    return `${prefix}[REDACTED]`;
  });
  return { text, count };
}

function parseAddress(header) {
  const s = String(header || "").replace(/[‹⟨]/g, "<").replace(/[›⟩]/g, ">").trim();
  const angle = s.match(/^(.*?)<\s*([^>\s]+@[^>\s]+)\s*>/);
  if (angle) {
    return {
      displayName: angle[1].replace(/^["']|["']$/g, "").trim(),
      address: angle[2].trim().toLowerCase(),
    };
  }
  const bare = s.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  return {
    displayName: bare ? s.replace(bare[0], "").trim() : "",
    address: bare ? bare[0].toLowerCase() : "",
  };
}

function addressDomain(address) {
  if (!address || !address.includes("@")) return "";
  return address.split("@").pop().replace(/\.$/, "").toLowerCase();
}

export function parseRawEmlClient(rawEml) {
  const normalized = String(rawEml || "").replace(/\r\n/g, "\n");
  const splitIdx = normalized.indexOf("\n\n");
  const headerBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const bodyBlock = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : "";

  // Unfold multiline headers
  const unfolded = headerBlock.replace(/\n[ \t]+/g, " ");
  const getHeader = (name) => {
    const m = unfolded.match(new RegExp(`^${name}:\\s*(.*)$`, "im"));
    return m ? m[1].trim() : "";
  };

  const attachmentNames = [];
  for (const m of bodyBlock.matchAll(/filename\s*=\s*"?([^"\r\n;]+)"?/gi)) {
    const name = m[1].trim();
    if (name && !attachmentNames.includes(name)) attachmentNames.push(name);
  }
  for (const m of bodyBlock.matchAll(/name\s*=\s*"?([^"\r\n;]+\.[a-z0-9]{1,8})"?/gi)) {
    const name = m[1].trim();
    if (name && !attachmentNames.includes(name)) attachmentNames.push(name);
  }

  const cleanBody = bodyBlock.replace(HTML_TAG_RE, " ");
  return {
    from_header: getHeader("From"),
    reply_to: getHeader("Reply-To"),
    subject: getHeader("Subject"),
    body: cleanBody,
    attachment_names: attachmentNames.slice(0, 20),
  };
}

function extractUrls(text, limit = 12) {
  const out = [];
  const seen = new Set();
  for (const m of String(text || "").matchAll(URL_RE)) {
    const cleaned = m[0].replace(/[.,;:!?]+$/, "");
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
    if (out.length >= limit) break;
  }
  return out;
}

function matchesOfficialBrandOrAlias(domain, trustedBrands) {
  const d = domain.toLowerCase();
  for (const b of trustedBrands) {
    const bd = String(b.registered_domain || "").toLowerCase();
    if (d === bd || d.endsWith(`.${bd}`)) return b;
    for (const a of b.aliases || []) {
      const al = String(a).toLowerCase();
      if (al.includes(".") && (d === al || d.endsWith(`.${al}`))) return b;
    }
  }
  return null;
}

function checkWholeWordTerm(text, term) {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`\\b${escaped}\\b`, "i").test(text);
}

export function evaluateEmailOffline(input, trustedBrands) {
  const brands = Array.isArray(trustedBrands) ? trustedBrands : [];
  const redaction = redactSensitiveText(input.body || "");
  const subjRedaction = redactSensitiveText(input.subject || "");
  const safeBody = redaction.text;
  const safeSubject = subjRedaction.text;
  const redactedCount = redaction.count + subjRedaction.count;

  const { displayName, address: senderAddr } = parseAddress(input.from_header);
  const { address: replyAddr } = parseAddress(input.reply_to);
  const senderDomain = addressDomain(senderAddr);
  const replyDomain = addressDomain(replyAddr);

  const indicators = [];
  let score = 0;
  let matchedBrand = null;
  let reportChannel = null;
  let senderIsOfficial = false;

  if (senderDomain) {
    const official = matchesOfficialBrandOrAlias(senderDomain, brands);
    if (official) {
      senderIsOfficial = true;
      matchedBrand = { company_name: official.company_name, official_domain: official.registered_domain };
      reportChannel = official.official_report_url || null;
      indicators.push({
        code: "OFFICIAL_SENDER_DOMAIN",
        severity: "info",
        points: 0,
        message: `Sender domain '${senderDomain}' matches ${official.company_name}'s official record (headers can still be spoofed without SPF/DKIM/DMARC).`,
      });
    } else {
      try {
        const res = evaluateUrlOffline(`https://${senderDomain}/`, brands);
        if (res.matched_brand && !res.is_official) {
          matchedBrand = res.matched_brand;
          reportChannel = res.official_report_channel || null;
          const first = res.indicators[0];
          if (first) {
            indicators.push({
              code: `SENDER_${first.code}`,
              severity: "high",
              points: first.points,
              message: first.message,
            });
            score += first.points;
          }
        }
      } catch {
        // Ignore unparseable sender host
      }
    }
  }

  // Display-name mismatch (>= 4-char whole word so short names like "X" never falsely match "Alex")
  const dispLow = displayName.toLowerCase();
  if (dispLow && !senderIsOfficial) {
    for (const b of brands) {
      const bd = String(b.registered_domain || "").toLowerCase();
      const bCore = bd.split(".")[0];
      const terms = [b.company_name.toLowerCase(), bCore, ...(b.aliases || []).filter((a) => !a.includes(".") && a.length >= 5).map((a) => a.toLowerCase())]
        .filter((t) => t.length >= 4);
      if (terms.some((t) => checkWholeWordTerm(dispLow, t)) && senderDomain !== bd) {
        matchedBrand = matchedBrand || { company_name: b.company_name, official_domain: bd };
        reportChannel = reportChannel || b.official_report_url || null;
        indicators.push({
          code: "DISPLAY_NAME_MISMATCH",
          severity: "high",
          points: 32,
          message: `Display name mentions '${b.company_name}', but the sender address is from '${senderDomain || "unknown"}' instead of '${bd}'.`,
        });
        score += 32;
        break;
      }
    }
  }

  if (senderDomain && replyDomain && replyDomain !== senderDomain) {
    indicators.push({
      code: "REPLY_TO_MISMATCH",
      severity: "medium",
      points: 22,
      message: `Replies go to '${replyDomain}' instead of sender domain '${senderDomain}'.`,
    });
    score += 22;
  }

  const combined = `${safeSubject}\n${safeBody}`.toLowerCase();
  const urgencyHits = URGENCY_PHRASES.filter((p) => combined.includes(p));
  if (urgencyHits.length) {
    const pts = Math.min(28, 12 + (urgencyHits.length - 1) * 8);
    indicators.push({
      code: "URGENT_MANIPULATIVE_LANGUAGE",
      severity: "medium",
      points: pts,
      message: `Uses high-pressure wording (${urgencyHits.slice(0, 3).join(", ")}).`,
    });
    score += pts;
  }

  const sponsorHits = SPONSORSHIP_PHRASES.filter((p) => combined.includes(p));
  if (sponsorHits.length && !senderIsOfficial) {
    indicators.push({
      code: "SPONSORSHIP_LURE_PATTERN",
      severity: "medium",
      points: 18,
      message: `Matches creator-targeting sponsorship wording (${sponsorHits.slice(0, 3).join(", ")}). Verify independently before downloading files.`,
    });
    score += 18;
  }

  const financeHits = FINANCIAL_PHRASES.filter((p) => combined.includes(p));
  if (financeHits.length) {
    indicators.push({
      code: "FINANCIAL_OR_CRYPTO_LURE",
      severity: "medium",
      points: 20,
      message: `Mentions payment/wallet lure phrases (${financeHits.slice(0, 3).join(", ")}).`,
    });
    score += 20;
  }

  const attachments = [];
  for (const rawName of (input.attachment_names || []).slice(0, 20)) {
    const name = String(rawName || "").trim();
    if (!name) continue;
    const low = name.toLowerCase();
    const parts = low.split(".");
    const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : "";
    const isDouble = parts.length >= 3 && DANGEROUS_EXT.has(ext);
    if (isDouble) {
      attachments.push({ filename: name, severity: "critical", reason: "Double extension hides an executable behind a document extension." });
      indicators.push({ code: "DOUBLE_EXTENSION_ATTACHMENT", severity: "critical", points: 45, message: `Attachment '${name}' uses a disguised double extension.` });
      score += 45;
    } else if (DANGEROUS_EXT.has(ext)) {
      attachments.push({ filename: name, severity: "high", reason: `Executable/script type (${ext}) can run malicious code.` });
      indicators.push({ code: "EXECUTABLE_ATTACHMENT", severity: "high", points: 35, message: `Attachment '${name}' is a risky executable/script (${ext}).` });
      score += 35;
    } else if (CAUTION_EXT.has(ext)) {
      const pts = sponsorHits.length ? 22 : 12;
      attachments.push({ filename: name, severity: "medium", reason: `Archive or macro-capable file (${ext}) — common infostealer delivery format.` });
      indicators.push({ code: "ARCHIVE_OR_MACRO_ATTACHMENT", severity: "medium", points: pts, message: `Attachment '${name}' (${ext}) can hide malicious files or macros.` });
      score += pts;
    } else {
      attachments.push({ filename: name, severity: "info", reason: "Filename is not flagged as executable, though never assume an attachment is safe." });
    }
  }

  const links = [];
  let worstLinkScore = 0;
  for (const rawUrl of extractUrls(`${safeSubject}\n${safeBody}`)) {
    try {
      const res = evaluateUrlOffline(rawUrl, brands);
      links.push({
        url: res.normalized_url,
        registered_domain: res.registered_domain,
        verdict_status: res.verdict_status,
        risk_score: res.risk_score,
        recommended_action: res.recommended_action,
      });
      if (res.risk_score > worstLinkScore) worstLinkScore = res.risk_score;
      if (res.matched_brand && !res.is_official && !matchedBrand) {
        matchedBrand = res.matched_brand;
        reportChannel = reportChannel || res.official_report_channel || null;
      }
    } catch {
      // Skip malformed URL
    }
  }

  if (worstLinkScore >= 50) {
    const pts = Math.min(40, Math.floor(worstLinkScore * 0.6));
    indicators.push({ code: "SUSPICIOUS_EMBEDDED_LINK", severity: "high", points: pts, message: `Contains a high-risk embedded link (top link score: ${worstLinkScore}/100).` });
    score += pts;
  } else if (worstLinkScore >= 25) {
    indicators.push({ code: "CAUTION_EMBEDDED_LINK", severity: "medium", points: 15, message: `Contains a caution link (top link score: ${worstLinkScore}/100).` });
    score += 15;
  }

  score = Math.max(0, Math.min(100, score));
  let verdict = "unknown";
  let action = "allow";
  let explanation = "No strong phishing indicators found in the submitted text. Stay cautious with unexpected requests.";
  if (score >= 70) {
    verdict = "suspected";
    action = score >= 80 ? "block" : "warn";
    explanation = "Strong phishing warning! Do not click links, reply with personal details, or open attachments.";
  } else if (score >= 40) {
    verdict = "suspected";
    action = "warn";
    explanation = "Multiple phishing or impersonation warning signs detected. Verify via an official channel.";
  } else if (score >= 20) {
    verdict = "suspected";
    action = "info";
    explanation = "Some caution indicators detected. Double-check the sender address and links.";
  } else if (senderIsOfficial && links.length === 0) {
    verdict = "trusted_official";
  } else if (score === 0) {
    score = 5;
  }

  return {
    sender_address: senderAddr || null,
    sender_domain: senderDomain || null,
    verdict_status: verdict,
    risk_score: score,
    recommended_action: action,
    explanation,
    indicators,
    links,
    attachments,
    matched_brand: matchedBrand,
    official_report_channel: reportChannel,
    redacted_count: redactedCount,
    redacted_body: safeBody,
    note: "Runs 100% locally in your browser. SafeClick never connects to your inbox or executes attachments.",
  };
}

export function extractInstagramUsername(raw) {
  let clean = String(raw || "").trim().replace(/^@/, "");
  if (clean.includes("://") || /^((www\.)?instagram\.com\/)/i.test(clean)) {
    const candidate = clean.includes("://") ? clean : `https://${clean}`;
    try {
      const segs = new URL(candidate).pathname.split("/").filter(Boolean);
      if (segs.length) clean = segs[0];
    } catch {
      // Keep clean
    }
  }
  return clean.replace(/\/+$/, "").toLowerCase();
}

function stripModifiersAndDigits(handle) {
  const parts = String(handle || "").toLowerCase().split(/[._-]+/).filter(Boolean);
  const filtered = parts.filter((p) => !IMPERSONATION_MODIFIERS.has(p));
  const base = filtered.length ? filtered.join("") : parts.join("");
  return base.replace(/\d+$/, "");
}

export function evaluateSocialProfileOffline(input, trustedBrands) {
  const brands = Array.isArray(trustedBrands) ? trustedBrands : [];
  const username = extractInstagramUsername(input.username_or_url);
  if (!username) throw new Error("Enter a valid username or Instagram profile URL.");

  const realHandle = extractInstagramUsername(input.compare_to_official_handle || "");
  const displayLow = String(input.display_name || "").trim().toLowerCase();
  const bioLow = String(input.bio || "").trim().toLowerCase();
  const handleParts = username.split(/[._-]+/).filter(Boolean);
  const foldedHandle = foldConfusables(stripModifiersAndDigits(username));

  const indicators = [];
  let score = 0;
  let matchedBrand = null;

  if (realHandle) {
    if (username === realHandle) {
      indicators.push({
        code: "EXACT_HANDLE_MATCH",
        severity: "info",
        points: 0,
        message: `Username '@${username}' matches the handle you entered as official.`,
      });
    } else {
      const realBase = foldConfusables(stripModifiersAndDigits(realHandle));
      const dist = levenshteinDistance(foldedHandle, realBase);
      if (realBase && (foldedHandle === realBase || (realBase.length >= 4 && dist > 0 && dist <= 2) || foldedHandle.includes(realBase))) {
        indicators.push({
          code: "CREATOR_HANDLE_SIMILARITY",
          severity: "high",
          points: 36,
          message: `Username '@${username}' closely resembles '@${realHandle}'. Verify follower history and linked official site.`,
        });
        score += 36;
      }
    }
  } else {
    for (const b of brands) {
      const bd = String(b.registered_domain || "").toLowerCase();
      const bCore = bd.split(".")[0];
      if (bCore.length < 4) continue;
      const foldedBrand = foldConfusables(bCore);
      if (username === bCore) {
        matchedBrand = { company_name: b.company_name, official_domain: bd };
        indicators.push({
          code: "MATCHES_KNOWN_BRAND_HANDLE",
          severity: "info",
          points: 0,
          message: `Handle matches ${b.company_name}'s name — still verify badge inside Instagram.`,
        });
        break;
      }
      const dist = levenshteinDistance(foldedHandle, foldedBrand);
      if (foldedHandle === foldedBrand || (bCore.length >= 5 && dist > 0 && dist <= 1) || handleParts.includes(bCore)) {
        matchedBrand = { company_name: b.company_name, official_domain: bd };
        indicators.push({
          code: "BRAND_HANDLE_SIMILARITY",
          severity: "medium",
          points: 30,
          message: `Username '@${username}' resembles ${b.company_name} ('${bd}').`,
        });
        score += 30;
        break;
      }
    }
  }

  const modHits = [...new Set(handleParts.filter((p) => IMPERSONATION_MODIFIERS.has(p)))].sort();
  if (modHits.length) {
    const pts = score > 0 ? 20 : 10;
    indicators.push({
      code: "IMPERSONATION_MODIFIER_WORD",
      severity: score > 0 ? "medium" : "low",
      points: pts,
      message: `Handle includes impersonation/lure word(s): ${modHits.join(", ")}.`,
    });
    score += pts;
  }

  if (/(\.|_){2,}/.test(username) || /\d{4,}$/.test(username)) {
    indicators.push({
      code: "UNUSUAL_HANDLE_PATTERN",
      severity: "low",
      points: 12,
      message: "Handle uses repeated separators or trailing random numbers.",
    });
    score += 12;
  }

  const bioHits = SCAM_BIO_PHRASES.filter((p) => bioLow.includes(p));
  if (bioHits.length) {
    const pts = Math.min(35, 18 + (bioHits.length - 1) * 9);
    indicators.push({
      code: "SCAM_BIO_PATTERN",
      severity: "high",
      points: pts,
      message: `Profile bio contains high-risk scam phrase(s): ${bioHits.slice(0, 3).join(", ")}.`,
    });
    score += pts;
  }

  if (displayLow && !matchedBrand) {
    for (const b of brands) {
      const bd = String(b.registered_domain || "").toLowerCase();
      const bCore = bd.split(".")[0];
      if (bCore.length < 4) continue;
      if (checkWholeWordTerm(displayLow, bCore) && !username.includes(bCore)) {
        matchedBrand = { company_name: b.company_name, official_domain: bd };
        indicators.push({
          code: "DISPLAY_NAME_BRAND_CLAIM",
          severity: "medium",
          points: 24,
          message: `Display name mentions ${b.company_name} while '@${username}' does not match.`,
        });
        score += 24;
        break;
      }
    }
  }

  if (input.external_url && input.external_url.trim()) {
    try {
      const linkRes = evaluateUrlOffline(input.external_url.trim(), brands);
      if (linkRes.risk_score >= 25) {
        const pts = Math.min(35, Math.floor(linkRes.risk_score * 0.6));
        indicators.push({
          code: "SUSPICIOUS_BIO_LINK",
          severity: linkRes.risk_score >= 50 ? "high" : "medium",
          points: pts,
          message: `External bio link points to '${linkRes.registered_domain}' (risk score ${linkRes.risk_score}/100).`,
        });
        score += pts;
      }
    } catch {
      indicators.push({
        code: "INVALID_BIO_LINK",
        severity: "low",
        points: 8,
        message: "Submitted external bio link is not a standard http:// or https:// URL.",
      });
      score += 8;
    }
  }

  score = Math.max(0, Math.min(100, score));
  let verdict = "unknown";
  let action = "allow";
  let explanation = "No strong impersonation indicators found in the submitted public details.";
  if (score >= 55) {
    verdict = "suspected";
    action = "warn";
    explanation = "Multiple impersonation or scam indicators found. Do not send money, OTPs, or personal info.";
  } else if (score >= 28) {
    verdict = "suspected";
    action = "info";
    explanation = "Some caution indicators found. A similar username alone does not prove an account is fake.";
  } else if (score === 0) {
    score = 5;
  }

  return {
    username,
    verdict_status: verdict,
    risk_score: score,
    recommended_action: action,
    explanation,
    indicators,
    matched_brand: matchedBrand,
    official_report_channel: INSTAGRAM_REPORT_URL,
    note: "Runs 100% locally in your browser using public info you paste (never scrapes behind Instagram logins).",
  };
}
