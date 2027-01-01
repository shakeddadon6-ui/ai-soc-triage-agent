import assert from "node:assert/strict";
import test from "node:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { importRadarEvent } = require("../demo/radar_import.js");

const b64url = (obj) =>
  Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");

const b64urlPadded = (obj) =>
  Buffer.from(JSON.stringify(obj), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

function runWith(rawParam) {
  const logs = [];
  const banner = { textContent: "", style: { display: "none" } };
  const search = rawParam === null ? "" : "?radar_event=" + encodeURIComponent(rawParam);
  const ok = importRadarEvent({ search, logs, banner });
  return { ok, logs, banner };
}

// 1. missing param, broken input, length cap, whitespace, bad padding
assert.equal(runWith(null).ok, false);
assert.equal(runWith("%%%").ok, false);
assert.equal(runWith("a".repeat(4097)).ok, false);
assert.equal(runWith("a".repeat(5)).ok, false);
assert.equal(runWith("Y=").ok, false);
assert.equal(runWith("YQ=").ok, false);
assert.equal(runWith("YQA==").ok, false);
assert.equal(runWith("YQ===").ok, false);
assert.equal(runWith(b64url({ source_ip: "203.0.113.9" }) + " ").ok, false);

// 2. unpadded and padded base64url both pass
const padded2 = b64urlPadded({ source_ip: "203.0.113.10" });
assert.ok(padded2.endsWith("=="));
const resPad2 = runWith(padded2);
assert.equal(resPad2.ok, true);
assert.equal(resPad2.logs[0].source_ip, "203.0.113.10");

const padded1 = b64urlPadded({ source_ip: "203.0.113.100" });
assert.ok(padded1.endsWith("=") && !padded1.endsWith("=="));
const resPad1 = runWith(padded1);
assert.equal(resPad1.ok, true);
assert.equal(resPad1.logs[0].source_ip, "203.0.113.100");

const resUnpadded = runWith(b64url({ source_ip: "203.0.113.10" }));
assert.equal(resUnpadded.ok, true);
assert.equal(resUnpadded.logs[0].source_ip, "203.0.113.10");

// 3. hostile non-primitive values never throw
const hostile = runWith(b64url({
  event_id: { toString: 1 },
  source_ip: { toString: 1 },
  destination_host: [],
  user: true,
  raw_message: { toString: 1 },
  failed_attempts: { toString: 1 },
  abuse: { toString: 1 },
}));
assert.equal(hostile.ok, true);
assert.equal(hostile.logs[0].event_id, "RADAR-EVENT");
assert.equal(hostile.logs[0].source_ip, "0.0.0.0");
assert.equal(hostile.logs[0].destination_host, "radar-host");
assert.equal(hostile.logs[0].user, "radar-sensor");
assert.equal(hostile.logs[0].failed_attempts, 0);
assert.equal(hostile.logs[0].abuse, 0);

// 4. numbers: float, numeric string, bounds, half-numeric rejected
const floatAndStr = runWith(b64url({ abuse: 87.5, failed_attempts: "85" }));
assert.equal(floatAndStr.logs[0].abuse, 87);
assert.equal(floatAndStr.logs[0].failed_attempts, 85);

const floatStr = runWith(b64url({ abuse: "87.5", failed_attempts: " 12.9 " }));
assert.equal(floatStr.logs[0].abuse, 87);
assert.equal(floatStr.logs[0].failed_attempts, 12);

const clamped = runWith(b64url({ abuse: 150, failed_attempts: 1500 }));
assert.equal(clamped.logs[0].abuse, 100);
assert.equal(clamped.logs[0].failed_attempts, 999);

const negative = runWith(b64url({ abuse: -5, failed_attempts: "-10" }));
assert.equal(negative.logs[0].abuse, 0);
assert.equal(negative.logs[0].failed_attempts, 0);

const badNums = runWith(b64url({ abuse: "1e2", failed_attempts: "42abc" }));
assert.equal(badNums.logs[0].abuse, 0);
assert.equal(badNums.logs[0].failed_attempts, 0);

const overflowDigits = runWith(b64url({ abuse: "9".repeat(400) }));
assert.equal(overflowDigits.logs[0].abuse, 0);

// 5. event_id with no alphanumeric falls back to RADAR-EVENT
for (const weirdId of ["???", "---", "...", "___"]) {
  assert.equal(runWith(b64url({ event_id: weirdId })).logs[0].event_id, "RADAR-EVENT");
}
assert.equal(runWith(b64url({ event_id: "?RADAR-1?" })).logs[0].event_id, "RADAR-1");

// 6. valid and invalid IPv4/IPv6, including bracket-breaking attempts
for (const badIp of ["999.999.999.999", "192.0.2.01", "...", "::::", "::1]/evil", "::1]?q", "1.2.3.4:80"]) {
  assert.equal(runWith(b64url({ source_ip: badIp })).logs[0].source_ip, "0.0.0.0", badIp);
}

const validV6 = runWith(b64url({ source_ip: "2001:db8::1" }));
assert.equal(validV6.logs[0].source_ip, "2001:db8::1");

// 7. alias fields, banner, and abuse:0 taking precedence over risk_score
const aliases = runWith(b64url({
  event_id: "RADAR-ALIAS",
  src_ip: "198.51.100.7",
  dst_host: "srv-edge",
  username: "svc_net",
  type: "RADAR_PORT_SCAN",
  message: "exported alert",
  risk_score: 91.2,
}));
assert.equal(aliases.ok, true);
assert.equal(aliases.logs.length, 1);
assert.equal(aliases.logs[0].source_ip, "198.51.100.7");
assert.equal(aliases.logs[0].destination_host, "srv-edge");
assert.equal(aliases.logs[0].user, "svc_net");
assert.equal(aliases.logs[0].event_type, "RADAR_PORT_SCAN");
assert.equal(aliases.logs[0].raw_message, "exported alert");
assert.equal(aliases.logs[0].abuse, 91);
assert.equal(aliases.banner.style.display, "inline-block");
assert.match(aliases.banner.textContent, /RADAR-ALIAS.*198\.51\.100\.7/);

const zeroAbuse = runWith(b64url({ abuse: 0, risk_score: 95 }));
assert.equal(zeroAbuse.logs[0].abuse, 0);

// 8. injected-dependency guards
assert.equal(importRadarEvent({ search: "", logs: null, banner: null }), false);
assert.equal(importRadarEvent(), false);

// 9. whitespace, field fallback, alias blocking, and timestamp replacement
// A raw_message containing a newline keeps a space at that position
const nlMsg = runWith(b64url({ raw_message: "powershell\n-enc" }));
assert.equal(nlMsg.logs[0].raw_message, "powershell -enc");

// An empty abuse falls back to risk_score, and a real zero is preserved
const emptyAbuse = runWith(b64url({ abuse: "", risk_score: 90 }));
assert.equal(emptyAbuse.logs[0].abuse, 90);
const realZeroAbuse = runWith(b64url({ abuse: 0, risk_score: 90 }));
assert.equal(realZeroAbuse.logs[0].abuse, 0);

// A truthy but invalid source_ip does not block the alias
const invalidIpObj = runWith(b64url({ source_ip: {}, src_ip: "203.0.113.9" }));
assert.equal(invalidIpObj.logs[0].source_ip, "203.0.113.9");

// An unparseable timestamp is replaced; a valid one is preserved
const badTime = runWith(b64url({ timestamp: "not-a-date" }));
assert.ok(Number.isFinite(Date.parse(badTime.logs[0].timestamp)));
const goodTimeStr = "2023-10-27T10:00:00Z";
const goodTime = runWith(b64url({ timestamp: goodTimeStr }));
assert.equal(goodTime.logs[0].timestamp, goodTimeStr);


test("invalid UTF-8 cannot be silently repaired into an event", () => {
  const bytes = Buffer.concat([Buffer.from('{"user":"'), Buffer.from([255]), Buffer.from('"}')]);
  const { ok, logs, banner } = runWith(bytes.toString("base64url"));
  assert.equal(ok, false);
  assert.equal(logs.length, 0);
  assert.equal(banner.style.display, "none");
});

test("validate the entire source IP before any display sanitization", () => {
  for (const ip of ["192.0.\u200b2.1", "192.0.2.1\0", "fe80::1%eth0",
    "ffff:ffff:ffff:ffff:ffff:ffff:192.168.100.100x"]) {
    assert.equal(runWith(b64url({ source_ip: ip })).logs[0].source_ip, "0.0.0.0");
  }
  assert.equal(runWith(b64url({ source_ip: " 192.0.2.1 " })).logs[0].source_ip, "192.0.2.1");
});

test("nonfinite scores and null fallback", () => {
  for (const value of ["NaN", "Infinity", "-Infinity", "1_0"]) {
    assert.equal(runWith(b64url({ abuse: value })).logs[0].abuse, 0);
  }
  const overflow = Buffer.from('{"abuse":1e999}').toString("base64url");
  assert.equal(runWith(overflow).logs[0].abuse, 0);
  assert.equal(runWith(b64url({ abuse: null, risk_score: 91 })).logs[0].abuse, 91);
});
