"use strict";

function radarTrimHyphens(s) {
  let start = 0;
  let end = s.length;
  while (start < end && s[start] === "-") start += 1;
  while (end > start && s[end - 1] === "-") end -= 1;
  return s.slice(start, end);
}

function radarStr(v, max, dflt) {
  if (typeof v !== "string" && typeof v !== "number") return dflt;
  if (typeof v === "number" && !Number.isFinite(v)) return dflt;
  const t = String(v).replaceAll(/[^\x20-\x7E]/g, "").trim().slice(0, max);
  return t || dflt;
}

function radarClamp(v, hi) {
  let n = NaN;
  if (typeof v === "number") {
    n = v;
  } else if (typeof v === "string") {
    const trimmed = v.trim();
    if (/^[+-]?\d+(?:\.\d+)?$/.test(trimmed)) {
      n = Number(trimmed);
    }
  }
  return Number.isFinite(n) ? Math.max(0, Math.min(hi, Math.trunc(n))) : 0;
}

function radarIsValidIp(candidate) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(candidate)) {
    return candidate.split(".").every((o) => Number(o) <= 255 && String(Number(o)) === o);
  }
  if (!candidate.includes(":") || !/^[0-9a-fA-F:.]+$/.test(candidate)) return false;
  try {
    const u = new URL("https://[" + candidate + "]/");
    return u.hostname.startsWith("[") && u.hostname.endsWith("]")
      && u.pathname === "/" && !u.search && !u.hash;
  } catch {
    return false;
  }
}

function radarDecodeEvent(search) {
  const encoded = new URLSearchParams(search || "").get("radar_event");
  if (!encoded || encoded.length > 4096) return null;
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(encoded)) return null;
  if (encoded.includes("=") && encoded.length % 4 !== 0) return null;
  try {
    const b64 = encoded.replaceAll("-", "+").replaceAll("_", "/");
    const bytes = Uint8Array.from(atob(b64), (ch) => ch.codePointAt(0));
    const event = JSON.parse(new TextDecoder().decode(bytes));
    return event && typeof event === "object" && !Array.isArray(event) ? event : null;
  } catch {
    return null;
  }
}

function importRadarEvent({ search, logs, banner } = {}) {
  if (!Array.isArray(logs)) return false;
  const event = radarDecodeEvent(search);
  if (!event) return false;
  const ip = radarStr(event.source_ip || event.src_ip, 45, "0.0.0.0");
  const rawId = radarTrimHyphens(
    radarStr(event.event_id, 64, "RADAR-EVENT").replaceAll(/[^A-Za-z0-9_.:-]+/g, "-")
  );
  logs.unshift({
    event_id: /[A-Za-z0-9]/.test(rawId) ? rawId : "RADAR-EVENT",
    timestamp: radarStr(event.timestamp, 40, new Date().toISOString()),
    source_ip: radarIsValidIp(ip) ? ip : "0.0.0.0",
    destination_host: radarStr(event.destination_host || event.dst_host, 80, "radar-host"),
    user: radarStr(event.user || event.username, 80, "radar-sensor"),
    event_type: radarStr(event.event_type || event.type, 80, "RADAR_HIGH_RISK_CONNECTION"),
    raw_message: radarStr(
      event.raw_message || event.message,
      500,
      "Suspicious connection exported by 3D Cyber Radar."
    ),
    failed_attempts: radarClamp(event.failed_attempts, 999),
    abuse: radarClamp(event.abuse ?? event.risk_score, 100),
    country: "RADAR",
  });
  if (banner) {
    banner.textContent =
      `Imported from 3D Cyber Radar - ${logs[0].event_id} (${logs[0].source_ip}) is triaged first below.`;
    banner.style.display = "inline-block";
  }
  return true;
}

if (typeof module === "object" && module !== null && module.exports) {
  module.exports = { importRadarEvent };
}
