// Mandgrid wire-format v1 — independent JavaScript implementation.
//
// Written from spec/SPEC.md and spec/conformance/vectors.json only
// (iteration 21). Node.js standard library only; no dependencies.
//
// Scope: canonical JSON, Ed25519 sign/verify, mandate compilation,
// attenuation, delegation-chain verification, receipt hash chains,
// receipt checkpoints and anchored receipts. Bonus: revocation
// records and anchor-log inclusion proofs. Provider presentations,
// commerce, profiles and the JSON-Schema layer are out of scope here.
//
// IMPORTANT (canonical JSON): JSON.parse cannot distinguish 100 from
// 100.0, and SPEC §2.1 hashes them differently ("100" vs "100.0").
// Documents that will be hashed/signature-checked MUST be parsed with
// parseJson() below, which preserves each number's lexeme in a
// JsonNumber. Plain JS numbers are also accepted by canonicalJson():
// integers encode as integers, non-integers with Python float repr;
// a programmatic float that happens to be integral (100.0) is
// indistinguishable from the integer 100 in JS, so use
// JsonNumber.fromFloat(100) when the float form is intended.

import crypto from "node:crypto";
import os from "node:os";

// ---------------------------------------------------------------- numbers

export class JsonNumber extends Number {
  constructor(raw) {
    super(Number(raw));
    this.raw = raw;
    this.isFloat = /[.eE]/.test(raw);
  }
  static fromFloat(x) {
    if (typeof x !== "number" || !Number.isFinite(x)) {
      throw new TypeError("fromFloat needs a finite number");
    }
    const n = new JsonNumber("0.0");
    // Bypass the raw lexeme: canonical form is Python repr of the value.
    Object.defineProperty(n, "valueOf", { value: () => x });
    n.raw = null;
    n.isFloat = true;
    n.floatValue = x;
    return n;
  }
  static fromInt(x) {
    const raw = typeof x === "bigint" ? x.toString() : String(x);
    if (!/^-?(0|[1-9][0-9]*)$/.test(raw)) throw new TypeError("not an integer");
    return new JsonNumber(raw);
  }
}

function isNum(v) {
  return v instanceof JsonNumber || typeof v === "number";
}
function numVal(v) {
  if (v instanceof JsonNumber && v.raw === null) return v.floatValue;
  return Number(v);
}
function isFiniteNum(v) {
  return isNum(v) && Number.isFinite(numVal(v));
}
// Integer test that respects the 100 vs 100.0 distinction for parsed
// documents. A plain JS 100.0 is indistinguishable from 100 and counts
// as an integer (documented limitation above).
function isIntNum(v) {
  if (v instanceof JsonNumber) return !v.isFloat;
  return typeof v === "number" && Number.isInteger(v);
}
function intBig(v) {
  if (v instanceof JsonNumber && v.raw !== null) return BigInt(v.raw);
  return BigInt(v);
}
function isPosInt(v) {
  return isIntNum(v) && intBig(v) >= 1n;
}
function isNonNegInt(v) {
  return isIntNum(v) && intBig(v) >= 0n;
}

// Python repr() for a finite double: shortest round-trip digits
// (JS Number#toExponential also yields shortest digits), formatted
// with Python's fixed-vs-exponent rule (exponent iff decExp < -4 or
// decExp >= 16, where the value is d.ddd * 10^decExp).
export function pythonFloatRepr(x) {
  if (!Number.isFinite(x)) throw new TypeError("non-finite float has no canonical form");
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const sign = x < 0 ? "-" : "";
  const [mantissa, expStr] = Math.abs(x).toExponential().split("e");
  const decExp = parseInt(expStr, 10);
  const digits = mantissa.replace(".", "").replace(/0+$/, "") || "0";
  if (decExp < -4 || decExp >= 16) {
    const m = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    const e = `${decExp < 0 ? "-" : "+"}${String(Math.abs(decExp)).padStart(2, "0")}`;
    return `${sign}${m}e${e}`;
  }
  const point = decExp + 1; // digits before the decimal point
  if (point <= 0) return `${sign}0.${"0".repeat(-point)}${digits}`;
  if (point >= digits.length) return `${sign}${digits}${"0".repeat(point - digits.length)}.0`;
  return `${sign}${digits.slice(0, point)}.${digits.slice(point)}`;
}

function canonicalNumber(v) {
  if (v instanceof JsonNumber) {
    if (!v.isFloat) {
      // Integer lexeme is already normalized by the JSON grammar,
      // except "-0", whose canonical form is "0" (Python int).
      return v.raw === "-0" ? "0" : v.raw;
    }
    return pythonFloatRepr(numVal(v));
  }
  if (typeof v === "bigint") return v.toString();
  if (!Number.isFinite(v)) throw new TypeError("non-finite number has no canonical form");
  if (Number.isInteger(v)) return BigInt(v).toString();
  return pythonFloatRepr(v);
}

// ---------------------------------------------------------------- JSON parse

// Strict JSON parser preserving number lexemes (JsonNumber) and
// duplicate-key last-wins semantics (SPEC §2.1). Rejects trailing
// data, control characters in strings, and malformed numbers.
export function parseJson(text) {
  if (typeof text !== "string") throw new TypeError("parseJson needs a string");
  let i = 0;
  const n = text.length;
  const err = (m) => new SyntaxError(`${m} at offset ${i}`);
  function ws() {
    while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++;
  }
  function parseString() {
    // text[i] === '"'
    i++;
    let out = "";
    while (i < n) {
      const c = text[i++];
      if (c === '"') return out;
      if (c === "\\") {
        if (i >= n) throw err("unterminated escape");
        const e = text[i++];
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw err("bad \\u escape");
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default: throw err("bad escape");
        }
      } else if (c < " ") {
        throw err("control character in string");
      } else {
        out += c;
      }
    }
    throw err("unterminated string");
  }
  function parseNumber() {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) throw err("bad number");
    i += m[0].length;
    return new JsonNumber(m[0]);
  }
  function parseValue() {
    ws();
    if (i >= n) throw err("unexpected end");
    const c = text[i];
    if (c === "{") {
      i++;
      const obj = {};
      ws();
      if (text[i] === "}") { i++; return obj; }
      for (;;) {
        ws();
        if (text[i] !== '"') throw err("object key must be a string");
        const key = parseString();
        ws();
        if (text[i] !== ":") throw err("expected ':'");
        i++;
        obj[key] = parseValue(); // duplicate keys: last wins
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return obj; }
        throw err("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i++;
      const arr = [];
      ws();
      if (text[i] === "]") { i++; return arr; }
      for (;;) {
        arr.push(parseValue());
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return arr; }
        throw err("expected ',' or ']'");
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    return parseNumber();
  }
  const value = parseValue();
  ws();
  if (i !== n) throw err("trailing data");
  return value;
}

// ---------------------------------------------------------------- canonical

function escapeString(s) {
  let out = '"';
  for (let k = 0; k < s.length; k++) {
    const code = s.charCodeAt(k);
    const c = s[k];
    if (c === '"') out += '\\"';
    else if (c === "\\") out += "\\\\";
    else if (c === "\b") out += "\\b";
    else if (c === "\f") out += "\\f";
    else if (c === "\n") out += "\\n";
    else if (c === "\r") out += "\\r";
    else if (c === "\t") out += "\\t";
    else if (code < 0x20 || code > 0x7e) {
      // SPEC §2.1 rule 3. Note: this also escapes DEL (U+007F),
      // matching Python ensure_ascii; the spec text says only
      // "non-ASCII" plus controls — see FINDINGS.md.
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else out += c;
  }
  return out + '"';
}

// Sort by Unicode code point (SPEC §2.1 rule 1), not UTF-16 units.
function compareCodePoints(a, b) {
  const ai = Array.from(a);
  const bi = Array.from(b);
  const len = Math.min(ai.length, bi.length);
  for (let k = 0; k < len; k++) {
    const d = ai[k].codePointAt(0) - bi[k].codePointAt(0);
    if (d !== 0) return d;
  }
  return ai.length - bi.length;
}

export function canonicalJson(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return escapeString(value);
  if (isNum(value) || typeof value === "bigint") return canonicalNumber(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort(compareCodePoints);
    return `{${keys.map((k) => `${escapeString(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`no canonical form for ${typeof value}`);
}

export function sha256Hex(data) {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return crypto.createHash("sha256").update(buf).digest("hex");
}
export function canonicalSha256(value) {
  return sha256Hex(canonicalJson(value));
}

// ---------------------------------------------------------------- Ed25519

const HEX = /^[0-9a-f]*$/;
function hexBytes(hex, bytes) {
  if (typeof hex !== "string" || hex.length !== bytes * 2 || !HEX.test(hex)) return null;
  return Buffer.from(hex, "hex");
}
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function publicKeyObject(raw32) {
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, raw32]),
    format: "der",
    type: "spki",
  });
}
function privateKeyObject(seed32) {
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed32]),
    format: "der",
    type: "pkcs8",
  });
}

export function ed25519PublicKey(seedHex) {
  const seed = hexBytes(seedHex, 32);
  if (!seed) throw new TypeError("seed must be 32 bytes lowercase hex");
  const der = crypto.createPublicKey(privateKeyObject(seed))
    .export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32).toString("hex");
}

export function ed25519Sign(seedHex, message) {
  const seed = hexBytes(seedHex, 32);
  if (!seed) throw new TypeError("seed must be 32 bytes lowercase hex");
  const msg = typeof message === "string" ? Buffer.from(message, "utf8") : message;
  return crypto.sign(null, msg, privateKeyObject(seed)).toString("hex");
}

// Returns false (never throws) for malformed keys/signatures.
export function ed25519Verify(publicKeyHex, message, signatureHex) {
  const pub = hexBytes(publicKeyHex, 32);
  const sig = hexBytes(signatureHex, 64);
  if (!pub || !sig) return false;
  try {
    const msg = typeof message === "string" ? Buffer.from(message, "utf8") : message;
    return crypto.verify(null, msg, publicKeyObject(pub), sig);
  } catch {
    return false;
  }
}
function verifyCanonical(publicKeyHex, body, signatureHex) {
  return ed25519Verify(publicKeyHex, Buffer.from(canonicalJson(body), "utf8"), signatureHex);
}

// ---------------------------------------------------------------- helpers

function isObj(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof JsonNumber);
}
function isHex(v, bytes) {
  return hexBytes(v, bytes) !== null;
}
class MandateError extends Error {}
function fail(msg) {
  throw new MandateError(msg);
}

// Lexical POSIX path resolution. SPEC §3.1 says paths are
// canonicalized through symlinks (realpath) at compile time; a
// third-party verifier on another machine (or with a nonexistent
// workspace, §4.3) cannot reproduce that, so verification here is
// lexical. See FINDINGS.md — this is a real spec gap.
function expandHome(p) {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return `${os.homedir()}${p.slice(1)}`;
  return p;
}
function normalizePosix(p) {
  const absolute = p.startsWith("/");
  const parts = [];
  for (const part of p.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length && parts[parts.length - 1] !== "..") parts.pop();
      else if (!absolute) parts.push("..");
    } else parts.push(part);
  }
  const joined = parts.join("/");
  if (absolute) return `/${joined}`;
  return joined === "" ? "." : joined;
}
function resolvePath(workspace, p) {
  const expanded = expandHome(p);
  if (expanded.startsWith("/")) return normalizePosix(expanded);
  return normalizePosix(`${workspace}/${expanded}`);
}
function isUnder(path, root) {
  if (path === root) return true;
  if (root === "/") return path.startsWith("/");
  return path.startsWith(`${root}/`);
}
function overlaps(a, b) {
  return isUnder(a, b) || isUnder(b, a);
}

function stringList(spec, field, { required = false } = {}) {
  const v = spec[field];
  if (v === undefined) {
    if (required) fail(`${field} is required`);
    return [];
  }
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
    fail(`${field} must be a list of strings`);
  }
  return v;
}
function validHost(h) {
  // SPEC: exact hostnames, no wildcards, no paths, ASCII/punycode.
  // Label rules beyond that are not stated; this is the strictest
  // reading that still accepts punycode (xn--...) names.
  return typeof h === "string"
    && h.length > 0 && h.length <= 253
    && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(h);
}
function hostList(list, field) {
  const out = [];
  for (const h of list) {
    if (typeof h !== "string") fail(`${field} must be a list of strings`);
    const lower = h.toLowerCase();
    if (!validHost(lower)) fail(`invalid host in ${field}: ${h}`);
    if (!out.includes(lower)) out.push(lower);
  }
  return out;
}
function relativeConfigList(spec, field) {
  const list = stringList(spec, field);
  for (const p of list) {
    const parts = p.split(/[\\/]/);
    if (p === "" || p.startsWith("/") || p.startsWith("\\") || /^[A-Za-z]:/.test(p)
      || parts.includes("..")) {
      fail(`${field} entries must be relative and stay inside: ${p}`);
    }
  }
  return list;
}

// ---------------------------------------------------------------- mandate compile

const SPEND_KEYS = new Set([
  "currency", "total_minor", "per_transaction_minor",
  "approval_threshold_minor", "merchants", "categories",
  "category_limits_minor", "merchant_limits_minor", "expires_at",
]);

function compileSpend(spend, mandateExpiresAt, now) {
  if (!isObj(spend)) fail("spend must be an object");
  for (const k of Object.keys(spend)) {
    if (!SPEND_KEYS.has(k)) fail(`spend has unknown keys: ${k}`);
  }
  if (typeof spend.currency !== "string" || !/^[A-Z]{3}$/.test(spend.currency)) {
    fail("spend.currency must be an ISO 4217 code");
  }
  if (!isPosInt(spend.total_minor)) fail("spend.total_minor must be a positive integer");
  const total = intBig(spend.total_minor);
  let perTx = total;
  if (spend.per_transaction_minor !== undefined) {
    if (!isPosInt(spend.per_transaction_minor)) fail("spend.per_transaction_minor must be a positive integer");
    perTx = intBig(spend.per_transaction_minor);
    if (perTx > total) fail("spend.per_transaction_minor exceeds total_minor");
  }
  let threshold = perTx;
  if (spend.approval_threshold_minor !== undefined) {
    if (!isPosInt(spend.approval_threshold_minor)) fail("spend.approval_threshold_minor must be a positive integer");
    threshold = intBig(spend.approval_threshold_minor);
    if (threshold > perTx) fail("spend.approval_threshold_minor exceeds per_transaction_minor");
  }
  const allowlist = (field) => {
    const v = spend[field];
    if (!Array.isArray(v) || v.length === 0
      || v.some((x) => typeof x !== "string" || x === "" || x.includes("*"))) {
      fail(`spend.${field} must be a non-empty list of exact ids`);
    }
    return [...new Set(v)];
  };
  const merchants = allowlist("merchants");
  const categories = allowlist("categories");
  const sublimits = (field, allowed) => {
    const v = spend[field];
    if (v === undefined) return {};
    if (!isObj(v)) fail(`spend.${field} must be an object`);
    const out = {};
    for (const [k, val] of Object.entries(v)) {
      if (!allowed.includes(k)) fail(`spend.${field} key outside allowlist: ${k}`);
      if (!isPosInt(val)) fail(`spend.${field}.${k} must be a positive integer`);
      out[k] = intBig(val);
    }
    return out;
  };
  let expiresAt = mandateExpiresAt;
  let expiresExplicit = false;
  if (spend.expires_at !== undefined) {
    if (!isFiniteNum(spend.expires_at)) fail("spend.expires_at must be a number");
    expiresAt = numVal(spend.expires_at);
    expiresExplicit = true;
    if (expiresAt > mandateExpiresAt) fail("spend.expires_at outlives the mandate");
    if (now > expiresAt) fail("spend grant is already expired");
  }
  return {
    currency: spend.currency,
    totalMinor: total,
    perTransactionMinor: perTx,
    approvalThresholdMinor: threshold,
    merchants,
    categories,
    categoryLimits: sublimits("category_limits_minor", categories),
    merchantLimits: sublimits("merchant_limits_minor", merchants),
    expiresAt,
    expiresExplicit,
  };
}

// Compiles a mandate spec (SPEC §3.3) into normalized capabilities.
// Throws MandateError on any rejection rule. `now` is Unix seconds.
// Workspace existence is NOT required (third-party verification, §4.3).
export function compileMandate(spec, now) {
  if (!isObj(spec)) fail("mandate must be an object");
  if (spec.schema !== undefined && spec.schema !== "mandgrid-mandate/1") {
    fail(`unsupported mandate schema: ${spec.schema}`);
  }
  if (typeof spec.workspace !== "string" || spec.workspace === "") {
    fail("workspace is required");
  }
  if (!isFiniteNum(now) && typeof now !== "number") fail("now must be a number");
  const nowSec = numVal(now);
  const workspace = normalizePosix(expandHome(spec.workspace));
  const resolveList = (field) => stringList(spec, field).map((p) => {
    if (p === "") fail(`${field} entries must not be empty`);
    return resolvePath(workspace, p);
  });
  const readPaths = resolveList("read_paths");
  const writePaths = resolveList("write_paths");
  const secretPaths = resolveList("secret_paths");
  const protectedPaths = resolveList("protected_paths");
  for (const s of secretPaths) {
    if (!readPaths.some((r) => isUnder(s, r))) {
      fail(`secret path ${s} is not under any read_path`);
    }
  }
  const hosts = hostList(stringList(spec, "hosts"), "hosts");

  const commands = {};
  if (spec.commands !== undefined) {
    if (!isObj(spec.commands)) fail("commands must be an object");
    for (const [name, grant] of Object.entries(spec.commands)) {
      if (name === "" || name.includes("/")) fail(`invalid command name: ${name}`);
      if (!isObj(grant)) fail(`commands.${name} must be an object`);
      let prefixes = [];
      if (grant.allowed_arg_prefixes !== undefined) {
        if (!Array.isArray(grant.allowed_arg_prefixes)
          || grant.allowed_arg_prefixes.some((x) => typeof x !== "string")) {
          fail(`commands.${name}.allowed_arg_prefixes must be a list of strings`);
        }
        prefixes = grant.allowed_arg_prefixes;
      }
      let maxArgs = 32n;
      if (grant.max_args !== undefined) {
        if (!isPosInt(grant.max_args)) fail(`commands.${name}.max_args must be a positive integer`);
        maxArgs = intBig(grant.max_args);
      }
      commands[name] = { allowedArgPrefixes: prefixes, maxArgs };
    }
  }

  let expiresAt;
  if (spec.expires_at !== undefined) {
    if (!isFiniteNum(spec.expires_at)) fail("expires_at must be a number");
    if (spec.ttl_seconds !== undefined && !isFiniteNum(spec.ttl_seconds)) {
      fail("ttl_seconds must be a number");
    }
    expiresAt = numVal(spec.expires_at);
  } else {
    const ttl = spec.ttl_seconds === undefined ? 3600 : numVal(spec.ttl_seconds);
    if (!isFiniteNum(spec.ttl_seconds ?? 3600) || ttl <= 0) {
      fail("ttl_seconds must be a positive number");
    }
    expiresAt = nowSec + ttl;
  }
  if (nowSec > expiresAt) fail("mandate is already expired");

  let budgetCalls = 100n;
  if (spec.budget_calls !== undefined) {
    if (!isPosInt(spec.budget_calls)) fail("budget_calls must be a positive integer");
    budgetCalls = intBig(spec.budget_calls);
  }
  let budgetExecSeconds = null;
  if (spec.budget_exec_seconds !== undefined) {
    if (!isFiniteNum(spec.budget_exec_seconds) || numVal(spec.budget_exec_seconds) <= 0) {
      fail("budget_exec_seconds must be a positive number");
    }
    budgetExecSeconds = numVal(spec.budget_exec_seconds);
  }
  const hostBudgets = {};
  if (spec.host_budgets !== undefined) {
    if (!isObj(spec.host_budgets)) fail("host_budgets must be an object");
    for (const [h, v] of Object.entries(spec.host_budgets)) {
      const lower = h.toLowerCase();
      if (!hosts.includes(lower)) fail(`host_budgets key is not a granted host: ${h}`);
      if (!isPosInt(v)) fail(`host_budgets.${h} must be a positive integer`);
      hostBudgets[lower] = intBig(v);
    }
  }
  const env = {};
  if (spec.env !== undefined) {
    if (!isObj(spec.env)) fail("env must be an object");
    for (const [k, v] of Object.entries(spec.env)) {
      if (typeof v !== "string") fail("env must map strings to strings");
      env[k] = v;
    }
  }
  const agentConfig = relativeConfigList(spec, "agent_config");
  const mcpConfigs = relativeConfigList(spec, "mcp_configs");
  const agentHome = spec.agent_home === undefined ? "~" : spec.agent_home;
  if (typeof agentHome !== "string" || agentHome === "") fail("agent_home must be a string");

  let mcpServers = null;
  if (spec.mcp_servers !== undefined && spec.mcp_servers !== null) {
    mcpServers = stringList(spec, "mcp_servers");
    if (mcpServers.some((s) => s === "")) fail("mcp_servers entries must not be empty");
  }
  let mcpTools = null;
  if (spec.mcp_tools !== undefined && spec.mcp_tools !== null) {
    if (!isObj(spec.mcp_tools)) fail("mcp_tools must be an object or null");
    mcpTools = {};
    for (const [server, tools] of Object.entries(spec.mcp_tools)) {
      if (!Array.isArray(tools) || tools.some((t) => typeof t !== "string")) {
        fail(`mcp_tools.${server} must be a list of strings`);
      }
      mcpTools[server] = tools;
    }
  }
  let mcpStdio = null;
  if (spec.mcp_stdio !== undefined && spec.mcp_stdio !== null) {
    if (!isObj(spec.mcp_stdio)) fail("mcp_stdio must be an object or null");
    mcpStdio = {};
    for (const [server, grant] of Object.entries(spec.mcp_stdio)) {
      if (!isObj(grant)) fail(`mcp_stdio.${server} must be an object`);
      for (const k of Object.keys(grant)) {
        if (!["read_paths", "write_paths", "hosts"].includes(k)) {
          fail(`mcp_stdio.${server} has unknown keys: ${k}`);
        }
      }
      mcpStdio[server] = {
        readPaths: stringList(grant, "read_paths").map((p) => resolvePath(workspace, p)),
        writePaths: stringList(grant, "write_paths").map((p) => resolvePath(workspace, p)),
        hosts: hostList(stringList(grant, "hosts"), `mcp_stdio.${server}.hosts`),
      };
    }
  }
  if (spec.capability_profiles !== undefined) {
    stringList(spec, "capability_profiles");
  }
  const spend = spec.spend === undefined
    ? null
    : compileSpend(spec.spend, expiresAt, nowSec);

  return {
    workspace, readPaths, writePaths, secretPaths, protectedPaths,
    hosts, commands, expiresAt, budgetCalls, budgetExecSeconds,
    hostBudgets, env, agentConfig, agentHome, mcpServers, mcpTools,
    mcpConfigs, mcpStdio, spend,
  };
}

export function mandateCompiles(spec, now) {
  try {
    compileMandate(spec, now);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- attenuation

function guardCoverage(parentGuards, childReach, childGuards) {
  // Every part of a parent guard area the child can still reach must
  // remain guarded in the child (SPEC §4.2). The reachable part of a
  // guard area is the deeper of (reach, guard); a child guard must
  // cover that whole subtree, i.e. be an ancestor-or-equal of it.
  for (const guard of parentGuards) {
    for (const reach of childReach) {
      if (!overlaps(guard, reach)) continue;
      const intersection = isUnder(reach, guard) ? reach : guard;
      if (!childGuards.some((g) => isUnder(intersection, g))) return false;
    }
  }
  return true;
}

function prefixNarrows(childPrefix, parentPrefixes) {
  return parentPrefixes.some((p) => childPrefix === p
    || (childPrefix.startsWith(p) && [" ", "=", "/"].includes(childPrefix[p.length])));
}

// True iff child is narrower-or-equal in every dimension (SPEC §4.2).
// parentNow/childNow anchor ttl-based expiry of each spec.
export function checkAttenuation(parentSpec, childSpec, parentNow, childNow = parentNow) {
  let parent;
  let child;
  try {
    parent = compileMandate(parentSpec, parentNow);
    child = compileMandate(childSpec, childNow);
  } catch {
    return false;
  }
  if (child.workspace !== parent.workspace) return false;
  const pathsNarrow = (childPaths, parentPaths) =>
    childPaths.every((p) => parentPaths.some((q) => isUnder(p, q)));
  if (!pathsNarrow(child.readPaths, parent.readPaths)) return false;
  if (!pathsNarrow(child.writePaths, parent.writePaths)) return false;
  if (!guardCoverage(parent.secretPaths, child.readPaths, child.secretPaths)) return false;
  if (!guardCoverage(parent.protectedPaths, child.writePaths, child.protectedPaths)) return false;
  if (!child.hosts.every((h) => parent.hosts.includes(h))) return false;

  for (const [name, grant] of Object.entries(child.commands)) {
    const parentGrant = parent.commands[name];
    if (!parentGrant) return false;
    if (grant.maxArgs > parentGrant.maxArgs) return false;
    if (parentGrant.allowedArgPrefixes.length > 0) {
      if (grant.allowedArgPrefixes.length === 0) return false;
      if (!grant.allowedArgPrefixes.every(
        (p) => prefixNarrows(p, parentGrant.allowedArgPrefixes))) return false;
    }
  }
  for (const [k, v] of Object.entries(child.env)) {
    if (parent.env[k] !== v) return false;
  }
  if (parent.mcpServers !== null) {
    if (child.mcpServers === null) return false;
    if (!child.mcpServers.every((s) => parent.mcpServers.includes(s))) return false;
  }
  if (parent.mcpTools !== null) {
    if (child.mcpTools === null) return false;
    for (const [server, tools] of Object.entries(child.mcpTools)) {
      const parentTools = parent.mcpTools[server];
      if (!parentTools) return false;
      if (!tools.every((t) => parentTools.includes(t))) return false;
    }
  }
  // mcp_stdio: null is the minimal default (no explicit grants), not
  // "unrestricted" — the spec does not say this explicitly (§4.2 only
  // says "if the parent restricts"); see FINDINGS.md.
  const parentStdio = parent.mcpStdio ?? {};
  const childStdio = child.mcpStdio ?? {};
  for (const [server, grant] of Object.entries(childStdio)) {
    const parentGrant = parentStdio[server];
    if (!parentGrant) {
      if (grant.readPaths.length || grant.writePaths.length || grant.hosts.length) return false;
    } else {
      if (!pathsNarrow(grant.readPaths, parentGrant.readPaths)) return false;
      if (!pathsNarrow(grant.writePaths, parentGrant.writePaths)) return false;
      if (!grant.hosts.every((h) => parentGrant.hosts.includes(h))) return false;
    }
  }
  if (!child.agentConfig.every((p) => parent.agentConfig.includes(p))) return false;
  if (child.agentConfig.length > 0 && child.agentHome !== parent.agentHome) return false;
  // SPEC §4.2 does not mention mcp_configs; fail closed (subset).
  if (!child.mcpConfigs.every((p) => parent.mcpConfigs.includes(p))) return false;

  if (child.expiresAt > parent.expiresAt) return false;
  if (child.budgetCalls > parent.budgetCalls) return false;
  if (parent.budgetExecSeconds !== null) {
    if (child.budgetExecSeconds === null
      || child.budgetExecSeconds > parent.budgetExecSeconds) return false;
  }
  for (const [host, cap] of Object.entries(parent.hostBudgets)) {
    if (!child.hosts.includes(host)) continue;
    if (child.hostBudgets[host] === undefined || child.hostBudgets[host] > cap) return false;
  }

  if (child.spend !== null) {
    if (parent.spend === null) return false;
    const p = parent.spend;
    const c = child.spend;
    if (c.currency !== p.currency) return false;
    if (c.totalMinor > p.totalMinor) return false;
    if (c.perTransactionMinor > p.perTransactionMinor) return false;
    if (c.approvalThresholdMinor > p.approvalThresholdMinor) return false;
    if (!c.merchants.every((m) => p.merchants.includes(m))) return false;
    if (!c.categories.every((m) => p.categories.includes(m))) return false;
    for (const [k, cap] of Object.entries(p.categoryLimits)) {
      if (!c.categories.includes(k)) continue;
      if (c.categoryLimits[k] === undefined || c.categoryLimits[k] > cap) return false;
    }
    for (const [k, cap] of Object.entries(p.merchantLimits)) {
      if (!c.merchants.includes(k)) continue;
      if (c.merchantLimits[k] === undefined || c.merchantLimits[k] > cap) return false;
    }
    if (p.expiresExplicit && !c.expiresExplicit) return false;
    if (c.expiresAt > p.expiresAt) return false;
  }
  return true;
}

// ---------------------------------------------------------------- chain

const LINK_FIELDS = ["v", "mandate_id", "spec", "issuer", "subject",
  "parent_id", "issued_at"];

export function chainHash(chain) {
  return canonicalSha256(chain);
}

// SPEC §4.3. Returns true/false; never throws on malformed input.
export function verifyChain(chain, trustedRoot, now) {
  try {
    if (!Array.isArray(chain) || chain.length === 0) return false;
    if (!isHex(trustedRoot, 32)) return false;
    const seenIds = new Set();
    for (let idx = 0; idx < chain.length; idx++) {
      const link = chain[idx];
      if (!isObj(link)) return false;
      // §4.3 step 1 says "the eight fields"; §2.4 says unknown fields
      // in fixed-body signed documents are ignored. We require the
      // eight and ignore extras (never act on them). See FINDINGS.md.
      for (const f of [...LINK_FIELDS, "signature"]) {
        if (!(f in link)) return false;
      }
      if (!isIntNum(link.v) || intBig(link.v) !== 1n) return false;
      if (!isHex(link.mandate_id, 32)) return false;
      if (seenIds.has(link.mandate_id)) return false;
      seenIds.add(link.mandate_id);
      if (!isObj(link.spec)) return false;
      if (!isHex(link.issuer, 32) || !isHex(link.subject, 32)) return false;
      if (link.parent_id !== null && !isHex(link.parent_id, 32)) return false;
      if (!isFiniteNum(link.issued_at)) return false;
      const body = {};
      for (const f of LINK_FIELDS) body[f] = link[f];
      if (!verifyCanonical(link.issuer, body, link.signature)) return false;
      if (idx === 0) {
        if (link.issuer !== trustedRoot) return false;
        if (link.parent_id !== null) return false;
      } else {
        const prev = chain[idx - 1];
        if (link.parent_id !== prev.mandate_id) return false;
        if (link.issuer !== prev.subject) return false;
        if (!checkAttenuation(prev.spec, link.spec,
          numVal(prev.issued_at), numVal(link.issued_at))) return false;
      }
      // Each spec compiles as of its issued_at (§4.3 step 5).
      compileMandate(link.spec, numVal(link.issued_at));
    }
    const leaf = chain[chain.length - 1];
    const leafCompiled = compileMandate(leaf.spec, numVal(leaf.issued_at));
    if (numVal(now) > leafCompiled.expiresAt) return false;
    return true;
  } catch {
    return false;
  }
}

// Bonus (SPEC §4.4): is any link of the chain revoked by an honored
// record? Unauthorized/tampered records are inert.
export function isRevoked(chain, records) {
  if (!Array.isArray(chain) || !Array.isArray(records)) return false;
  for (const record of records) {
    if (!isObj(record)) continue;
    const idx = chain.findIndex((l) => isObj(l) && l.mandate_id === record.mandate_id);
    if (idx < 0) continue;
    if (!isIntNum(record.v) || intBig(record.v) !== 1n) continue;
    if (!isHex(record.revoked_by, 32) || !isFiniteNum(record.revoked_at)
      || typeof record.reason !== "string") continue;
    const authorized = new Set([chain[idx].issuer]);
    for (let k = 0; k < idx; k++) {
      authorized.add(chain[k].issuer);
      authorized.add(chain[k].subject);
    }
    if (!authorized.has(record.revoked_by)) continue;
    const body = {
      v: record.v, mandate_id: record.mandate_id,
      revoked_by: record.revoked_by, revoked_at: record.revoked_at,
      reason: record.reason,
    };
    if (verifyCanonical(record.revoked_by, body, record.signature)) return true;
  }
  return false;
}

// ---------------------------------------------------------------- receipts

const ZERO_HASH = "0".repeat(64);
const RECEIPT_BODY_FIELDS = ["seq", "ts", "tool", "detail", "decision",
  "reason", "labels", "usage", "prev_hash"];

export function receiptHash(receipt) {
  const body = {};
  for (const f of RECEIPT_BODY_FIELDS) body[f] = receipt[f];
  if ("meta" in receipt) body.meta = receipt.meta;
  return canonicalSha256(body);
}

// Third-party hash-chain verification (SPEC §5.2); the HMAC
// signature cannot be checked without the host-local key and is
// only format-checked.
export function verifyReceiptChain(receipts) {
  try {
    if (!Array.isArray(receipts)) return false;
    let prevHash = ZERO_HASH;
    for (let idx = 0; idx < receipts.length; idx++) {
      const r = receipts[idx];
      if (!isObj(r)) return false;
      if (!isIntNum(r.seq) || intBig(r.seq) !== BigInt(idx)) return false;
      if (!isFiniteNum(r.ts)) return false;
      if (typeof r.tool !== "string" || typeof r.detail !== "string"
        || typeof r.reason !== "string") return false;
      if (r.decision !== "executed" && r.decision !== "refused") return false;
      if (!Array.isArray(r.labels) || r.labels.some((l) => typeof l !== "string")) return false;
      const sorted = [...r.labels].sort(compareCodePoints);
      if (r.labels.some((l, k) => l !== sorted[k])) return false;
      if (new Set(r.labels).size !== r.labels.length) return false;
      if (!isObj(r.usage)) return false;
      if (!isFiniteNum(r.usage.exec_seconds) || numVal(r.usage.exec_seconds) < 0) return false;
      if (!isNonNegInt(r.usage.tool_calls) || !isNonNegInt(r.usage.verifications)) return false;
      if (r.prev_hash !== prevHash) return false;
      if (!isHex(r.hash, 32) || receiptHash(r) !== r.hash) return false;
      if (!isHex(r.signature, 32)) return false;
      if ("meta" in r && !isObj(r.meta)) return false;
      prevHash = r.hash;
    }
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- checkpoint

const CHECKPOINT_BODY_FIELDS = ["v", "schema", "signer", "subject",
  "mandate_id", "chain_hash", "root_issuer", "length", "head_hash",
  "prev_checkpoint_hash", "checkpoint_seq", "issued_at"];

export function verifyCheckpoint(checkpoint, options = {}) {
  try {
    const cp = checkpoint;
    if (!isObj(cp)) return false;
    if (!isIntNum(cp.v) || intBig(cp.v) !== 1n) return false;
    if (cp.schema !== "mandgrid-receipt-checkpoint/1") return false;
    if (!isHex(cp.signer, 32) || !isHex(cp.subject, 32)) return false;
    for (const f of ["mandate_id", "chain_hash", "root_issuer"]) {
      if (cp[f] !== null && !isHex(cp[f], 32)) return false;
    }
    if (!isNonNegInt(cp.length) || !isNonNegInt(cp.checkpoint_seq)) return false;
    if (!isHex(cp.head_hash, 32)) return false;
    if (cp.prev_checkpoint_hash !== null && !isHex(cp.prev_checkpoint_hash, 32)) return false;
    if (intBig(cp.checkpoint_seq) === 0n && cp.prev_checkpoint_hash !== null) return false;
    if (intBig(cp.checkpoint_seq) > 0n && cp.prev_checkpoint_hash === null) return false;
    if (!isFiniteNum(cp.issued_at)) return false;
    const body = {};
    for (const f of CHECKPOINT_BODY_FIELDS) body[f] = cp[f];
    if (!isHex(cp.checkpoint_hash, 32) || canonicalSha256(body) !== cp.checkpoint_hash) {
      return false;
    }
    if (!verifyCanonical(cp.signer, body, cp.signature)) return false;
    if (options.trustedSigners !== undefined
      && !options.trustedSigners.includes(cp.signer)) return false;

    const attestation = cp.anchor_attestation;
    if (options.requireAnchor && attestation === undefined) return false;
    if (attestation !== undefined) {
      if (!isObj(attestation)) return false;
      if (!isHex(attestation.anchor, 32)) return false;
      if (attestation.checkpoint_hash !== cp.checkpoint_hash) return false;
      if (!isFiniteNum(attestation.anchored_at)) return false;
      const attBody = {
        anchor: attestation.anchor,
        checkpoint_hash: attestation.checkpoint_hash,
        anchored_at: attestation.anchored_at,
      };
      if (!verifyCanonical(attestation.anchor, attBody, attestation.signature)) return false;
      if (options.trustedAnchors !== undefined
        && !options.trustedAnchors.includes(attestation.anchor)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function verifyAnchoredReceipts(receipts, checkpoint, options = {}) {
  try {
    if (!verifyCheckpoint(checkpoint, options)) return false;
    if (!Array.isArray(receipts)) return false;
    const length = Number(intBig(checkpoint.length));
    if (receipts.length < length) return false;
    if (!verifyReceiptChain(receipts.slice(0, length))) return false;
    const head = length === 0 ? ZERO_HASH : receipts[length - 1].hash;
    return head === checkpoint.head_hash;
  } catch {
    return false;
  }
}

// Bonus (SPEC §5.4): anchor-log inclusion proof.
export function verifyAnchorInclusion(proof, trustedAnchor) {
  try {
    if (!isObj(proof) || !isObj(proof.entry) || !isObj(proof.log_head)) return false;
    if (!isHex(trustedAnchor, 32)) return false;
    const entry = proof.entry;
    const head = proof.log_head;
    if (!isIntNum(entry.v) || intBig(entry.v) !== 1n) return false;
    if (entry.schema !== "mandgrid-anchor-log/1") return false;
    if (!isNonNegInt(entry.seq)) return false;
    if (!isHex(entry.prev_entry_hash, 32) || !isHex(entry.checkpoint_hash, 32)) return false;
    if (intBig(entry.seq) === 0n && entry.prev_entry_hash !== ZERO_HASH) return false;
    if (!isFiniteNum(entry.anchored_at)) return false;
    const entryBody = {
      v: entry.v, schema: entry.schema, seq: entry.seq,
      prev_entry_hash: entry.prev_entry_hash,
      checkpoint_hash: entry.checkpoint_hash,
      checkpoint: entry.checkpoint, anchored_at: entry.anchored_at,
    };
    if (!isHex(entry.entry_hash, 32) || canonicalSha256(entryBody) !== entry.entry_hash) {
      return false;
    }
    if (!verifyCanonical(trustedAnchor, entryBody, entry.signature)) return false;
    if (!isObj(entry.checkpoint)
      || entry.checkpoint.checkpoint_hash !== entry.checkpoint_hash) return false;
    if (!verifyCheckpoint(entry.checkpoint, {
      requireAnchor: true, trustedAnchors: [trustedAnchor],
    })) return false;
    if (entry.checkpoint.anchor_attestation.anchor !== trustedAnchor) return false;

    if (head.schema !== "mandgrid-anchor-log/1") return false;
    if (head.anchor !== trustedAnchor) return false;
    if (!isNonNegInt(head.length) || !isHex(head.head_hash, 32)) return false;
    const headBody = {
      schema: head.schema, anchor: head.anchor,
      length: head.length, head_hash: head.head_hash,
    };
    if (!verifyCanonical(trustedAnchor, headBody, head.signature)) return false;
    return intBig(entry.seq) < intBig(head.length);
  } catch {
    return false;
  }
}
