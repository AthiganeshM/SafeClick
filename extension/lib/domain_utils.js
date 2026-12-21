/**
 * Offline-safe domain parsing and lookalike heuristics for SafeClick Extension.
 * Used as an immediate local fallback if the FastAPI backend is offline.
 */

const MULTI_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "co.in", "org.in", "ac.in", "gov.in", "edu.in", "net.in",
  "com.au", "net.au", "org.au", "edu.au",
  "co.jp", "ne.jp", "or.jp", "ac.jp",
  "com.br", "org.br", "net.br",
  "co.nz", "org.nz", "com.sg", "co.za"
]);

const SUSPICIOUS_WORDS = new Set([
  "security", "verify", "verification", "secure", "login",
  "signin", "account", "support", "recovery", "update",
  "billing", "reward", "giveaway", "sponsor"
]);

const LOGIN_PATH_WORDS = ["login", "signin", "sign-in", "verify", "account", "password", "auth", "wallet"];

const CONFUSABLE_MAP = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
  "\u00f8": "o", "\u0142": "l", "\u0131": "i", "\u0111": "d", "\u00df": "s",
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
  "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
  "\u0455": "s", "\u043a": "k", "\u043c": "m",
  "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i"
};

const COMMON_WORD_BRANDS = new Set(["steam", "apple"]);
const BRAND_RISK_CONTEXT_WORDS = new Set([
  "login", "signin", "sign", "verify", "verification", "account", "secure", "security",
  "support", "locked", "unlock", "icloud", "trade", "offer", "wallet", "billing",
  "refund", "payment", "reward", "giveaway", "nitro", "password", "auth", "update", "reset",
  "claim", "community"
]);

function decodePunycodeLabel(input) {
  const lower = String(input || "").toLowerCase();
  if (!lower.startsWith("xn--")) return lower;
  const encoded = lower.slice(4);
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72;
  const digitVal = (code) => {
    if (code >= 48 && code <= 57) return code - 22;
    if (code >= 97 && code <= 122) return code - 97;
    return 36;
  };
  let n = 128, bias = initialBias, i = 0;
  const output = [];
  let basicEnd = encoded.lastIndexOf("-");
  if (basicEnd < 0) basicEnd = 0;
  for (let j = 0; j < basicEnd; j++) output.push(encoded.charCodeAt(j));
  let idx = basicEnd > 0 ? basicEnd + 1 : 0;
  while (idx < encoded.length) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= encoded.length) return lower;
      const digit = digitVal(encoded.charCodeAt(idx++));
      if (digit >= base) return lower;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const outLen = output.length + 1;
    let delta = oldi === 0 ? Math.floor((i - oldi) / damp) : (i - oldi) >> 1;
    delta += Math.floor(delta / outLen);
    let k = 0;
    for (; delta > ((base - tMin) * tMax) >> 1; k += base) {
      delta = Math.floor(delta / (base - tMin));
    }
    bias = Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i++, 0, n);
  }
  try {
    return String.fromCodePoint(...output);
  } catch {
    return lower;
  }
}

function decodeUnicodeHostname(hostname) {
  return String(hostname || "")
    .toLowerCase()
    .split(".")
    .map(decodePunycodeLabel)
    .join(".");
}

export function isScannableHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function isSafeWebUrl(rawUrl) {
  return isScannableHttpUrl(rawUrl);
}

function isIpHost(host) {
  const clean = host.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(":")) return true;
  return false;
}

export function extractRegisteredDomain(hostname) {
  const clean = String(hostname || "").trim().replace(/\.$/, "").toLowerCase();
  if (!clean) return { registeredDomain: "", subdomain: "" };
  if (isIpHost(clean) || clean === "localhost") {
    return { registeredDomain: clean, subdomain: "" };
  }
  const labels = clean.split(".").filter(Boolean);
  if (labels.length <= 2) {
    return { registeredDomain: clean, subdomain: "" };
  }
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_PART_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return {
      registeredDomain: labels.slice(-3).join("."),
      subdomain: labels.slice(0, -3).join(".")
    };
  }
  return {
    registeredDomain: lastTwo,
    subdomain: labels.slice(0, -2).join(".")
  };
}

export function foldConfusables(label) {
  const decomposed = String(label || "").toLowerCase().normalize("NFKD").replace(/\p{M}/gu, "");
  let out = "";
  for (const ch of decomposed) {
    out += CONFUSABLE_MAP[ch] ?? ch;
  }
  return out.replaceAll("rn", "m").replaceAll("vv", "w").replaceAll("cl", "d");
}

export function levenshteinDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const curr = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    prev = curr;
  }
  return prev[b.length];
}

function splitTokens(text) {
  return String(text || "").toLowerCase().split(/[-.]+/).filter(Boolean);
}

/**
 * Run SafeClick's core verification checks locally when the backend is unreachable.
 */
export function evaluateUrlOffline(rawUrl, trustedBrands) {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs can be scanned.");
  }

  const scheme = parsed.protocol.replace(":", "");
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const { registeredDomain, subdomain } = extractRegisteredDomain(hostname);
  const hasUserinfo = Boolean(parsed.username || parsed.password);
  const ipHost = isIpHost(hostname);
  const isPunycode = hostname.includes("xn--");

  // Clean normalized URL (strips embedded userinfo and fragments)
  const portPart = parsed.port ? `:${parsed.port}` : "";
  const normalizedUrl = `${parsed.protocol}//${hostname}${portPart}${parsed.pathname || "/"}${parsed.search}`;

  const brands = Array.isArray(trustedBrands) ? trustedBrands : [];

  // 1. Exact official domain OR verified companion/mail domain alias match
  for (const brand of brands) {
    const bDomain = String(brand.registered_domain || "").toLowerCase();
    const isCompanion = (brand.aliases || []).some((a) => {
      const al = String(a).trim().toLowerCase();
      return al.includes(".") && (registeredDomain === al || hostname === al || hostname.endsWith(`.${al}`));
    });
    if (registeredDomain === bDomain || isCompanion) {
      const indicators = [
        {
          code: "OFFICIAL_TRUSTED_DOMAIN",
          severity: "info",
          points: 0,
          message: `Registered domain '${registeredDomain}' matches ${brand.company_name}'s verified official record.`
        }
      ];
      if (scheme === "http") {
        indicators.push({
          code: "UNENCRYPTED_HTTP",
          severity: "low",
          points: 10,
          message: "Connection uses HTTP instead of HTTPS. Prefer the HTTPS version."
        });
      }
      return {
        normalized_url: normalizedUrl,
        registered_domain: registeredDomain,
        hostname,
        scheme,
        verdict_status: "trusted_official",
        risk_score: scheme === "http" ? 10 : 0,
        confidence: 0.9,
        is_official: true,
        matched_brand: { company_name: brand.company_name, official_domain: bDomain },
        indicators,
        recommended_action: "allow",
        explanation: `This URL belongs to ${brand.company_name}'s official registered domain (${bDomain}).`,
        official_report_channel: brand.official_report_url || null,
        pending_report_count: 0,
        offline_mode: true,
        note: "Offline local check active. DNS and HTTPS do not prove ownership."
      };
    }
  }

  const indicators = [];
  let score = 0;
  let matchedBrand = null;
  let reportChannel = null;

  const unicodeHost = decodeUnicodeHostname(hostname);
  const unicodeLabels = unicodeHost.split(".");
  const regCore = registeredDomain.split(".")[0];
  const unicodeRegCore = unicodeLabels.length >= 2 ? unicodeLabels[unicodeLabels.length - 2] : regCore;
  const foldedCore = foldConfusables(unicodeRegCore);
  const regTokens = splitTokens(regCore);
  const subTokens = splitTokens(subdomain);

  for (const brand of brands) {
    const bDomain = String(brand.registered_domain || "").toLowerCase();
    const bCore = bDomain.split(".")[0];
    const aliases = (brand.aliases || []).map((a) => String(a).toLowerCase()).filter((a) => a.length >= 4 && !a.includes("."));
    const keywords = [bCore, ...aliases].filter((kw) => kw.length >= 4);

    if (subdomain && (subdomain === bDomain || subdomain.endsWith(`.${bDomain}`) || subdomain.includes(bDomain))) {
      matchedBrand = { company_name: brand.company_name, official_domain: bDomain };
      reportChannel = brand.official_report_url || null;
      indicators.push({
        code: "BRAND_DOMAIN_IN_SUBDOMAIN",
        severity: "high",
        points: 40,
        message: `Hostname puts '${bDomain}' in a subdomain, but the real registered domain is '${registeredDomain}'.`
      });
      score += 40;
      break;
    }

    if (foldedCore === foldConfusables(bCore) && regCore !== bCore) {
      matchedBrand = { company_name: brand.company_name, official_domain: bDomain };
      reportChannel = brand.official_report_url || null;
      indicators.push({
        code: "HOMOGRAPH_LOOKALIKE",
        severity: "high",
        points: 42,
        message: `Registered domain '${registeredDomain}' visually mimics ${brand.company_name} ('${bDomain}').`
      });
      score += 42;
      break;
    }

    if (bCore.length >= 5 && regCore.length >= 4) {
      const dist = levenshteinDistance(foldedCore, bCore);
      const maxDist = bCore.length <= 7 ? 1 : 2;
      if (dist > 0 && dist <= maxDist) {
        matchedBrand = { company_name: brand.company_name, official_domain: bDomain };
        reportChannel = brand.official_report_url || null;
        indicators.push({
          code: "TYPOSQUAT_SIMILARITY",
          severity: "high",
          points: 32,
          message: `Registered domain '${registeredDomain}' is spelled very similarly to ${brand.company_name} ('${bDomain}').`
        });
        score += 32;
        break;
      }
    }

    const kwHit = keywords.find((kw) => {
      if (!(regTokens.includes(kw) || (kw.length >= 5 && regCore.includes(kw)))) return false;
      if (COMMON_WORD_BRANDS.has(kw)) {
        return [...regTokens, ...subTokens].some((t) => BRAND_RISK_CONTEXT_WORDS.has(t));
      }
      return true;
    });
    if (kwHit) {
      matchedBrand = { company_name: brand.company_name, official_domain: bDomain };
      reportChannel = brand.official_report_url || null;
      indicators.push({
        code: "BRAND_KEYWORD_LOOKALIKE",
        severity: "high",
        points: 35,
        message: `Registered domain '${registeredDomain}' contains trusted brand '${kwHit}' but is not '${bDomain}'.`
      });
      score += 35;
      break;
    }

    const subHit = keywords.find((kw) => kw.length >= 5 && subTokens.includes(kw));
    if (subHit) {
      matchedBrand = { company_name: brand.company_name, official_domain: bDomain };
      reportChannel = brand.official_report_url || null;
      indicators.push({
        code: "BRAND_IN_SUBDOMAIN",
        severity: "medium",
        points: 28,
        message: `Subdomain mentions '${subHit}' while the registered domain is '${registeredDomain}'.`
      });
      score += 28;
      break;
    }
  }

  if (isPunycode) {
    indicators.push({
      code: "PUNYCODE_OR_IDN_HOST",
      severity: "medium",
      points: 20,
      message: `Hostname uses punycode encoding ('${hostname}'), which can imitate trusted letters.`
    });
    score += 20;
  }

  if (hasUserinfo) {
    indicators.push({
      code: "URL_USERINFO_TRICK",
      severity: "high",
      points: 30,
      message: `URL contains '@' before the real host. The browser connects to '${registeredDomain}'.`
    });
    score += 30;
  }

  if (ipHost) {
    indicators.push({
      code: "RAW_IP_ADDRESS",
      severity: "medium",
      points: 25,
      message: "URL connects directly to an IP address instead of a recognizable domain name."
    });
    score += 25;
  }

  if (matchedBrand) {
    const hostTokens = [...regTokens, ...subTokens];
    const matchedWords = [...new Set(hostTokens.filter((t) => SUSPICIOUS_WORDS.has(t)))];
    if (matchedWords.length > 0) {
      indicators.push({
        code: "SUSPICIOUS_BRAND_KEYWORD_PAIR",
        severity: "medium",
        points: 18,
        message: `Hostname pairs a brand name with high-pressure keyword(s): ${matchedWords.join(", ")}.`
      });
      score += 18;
    }
  }

  if (subdomain && (subdomain.match(/\./g) || []).length >= 3) {
    indicators.push({
      code: "EXCESSIVE_SUBDOMAINS",
      severity: "low",
      points: 10,
      message: "Hostname has unusually many subdomains, sometimes used to hide the real domain."
    });
    score += 10;
  }

  const pathLower = (parsed.pathname || "/").toLowerCase();
  if (LOGIN_PATH_WORDS.some((w) => pathLower.includes(w)) && (score > 0 || scheme === "http")) {
    indicators.push({
      code: "LOGIN_PATH_KEYWORD",
      severity: "low",
      points: 12,
      message: "URL path references sign-in/verification keywords."
    });
    score += 12;
  }

  if (scheme === "http") {
    indicators.push({
      code: "UNENCRYPTED_HTTP",
      severity: "low",
      points: 10,
      message: "Site uses unencrypted HTTP instead of HTTPS."
    });
    score += 10;
  }

  score = Math.max(0, Math.min(100, score));
  let verdict = "unknown";
  let action = "allow";
  let confidence = 0.25;
  let explanation = "Unfamiliar domain with no local threat indicators. Unfamiliar sites are not automatically dangerous.";

  if (score >= 50) {
    verdict = "suspected";
    action = "warn";
    confidence = 0.68;
    explanation = "Multiple risk indicators were detected locally. Review carefully before continuing.";
  } else if (score >= 25) {
    verdict = "suspected";
    action = "info";
    confidence = 0.45;
    explanation = "Some caution indicators were found locally. Double-check the address.";
  } else if (score === 0) {
    score = 5;
  }

  return {
    normalized_url: normalizedUrl,
    registered_domain: registeredDomain,
    hostname,
    scheme,
    verdict_status: verdict,
    risk_score: score,
    confidence,
    is_official: false,
    matched_brand: matchedBrand,
    indicators,
    recommended_action: action,
    explanation,
    official_report_channel: reportChannel,
    pending_report_count: 0,
    offline_mode: true,
    note: "Offline local check active (backend unreachable). DNS and HTTPS do not prove ownership."
  };
}
