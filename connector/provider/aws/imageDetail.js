"use strict";

const crypto = require("crypto");
const { Readable } = require("stream");
const zlib = require("zlib");

// What an image says of itself, read without running it: its manifest, its config (a few KB)
// and the start of its first layer, where the operating system names itself.
const CONFIG_BYTES = 2 * 1024 * 1024;
// of a layer, unzipped
const LAYER_BYTES = 200 * 1024 * 1024;
const OS_MS = 15 * 1000;
const TEXT = 300;

// end of security support: Alpine and Ubuntu standard, Debian with LTS, the others' own (endoflife.date, 2026-12-19)
// shortcut: a release not here is "not known", never "supported"; add each new one
const SUPPORT_ENDS = {
  alpine: { name: "Alpine", "3.10": "2021-05-01", 3.11: "2021-11-01", 3.12: "2022-05-01", 3.13: "2022-11-01", 3.14: "2023-05-01", 3.15: "2023-11-01", 3.16: "2024-05-23", 3.17: "2024-11-22", 3.18: "2025-05-09", 3.19: "2025-11-01", "3.20": "2026-04-01", 3.21: "2026-11-01", 3.22: "2027-05-01", 3.23: "2027-11-01", 3.24: "2028-06-01", 3.25: "2028-11-01" },
  debian: { name: "Debian", 7: "2018-05-31", 8: "2020-06-30", 9: "2022-07-01", 10: "2024-06-30", 11: "2026-08-31", 12: "2028-06-30", 13: "2030-06-30" },
  ubuntu: { name: "Ubuntu", "14.04": "2019-04-25", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31", "22.04": "2027-06-01", "24.04": "2029-05-31", "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-29", "26.10": "2027-07-15" },
  amzn: { name: "Amazon Linux", 2018.03: "2023-12-31", 2: "2026-06-30", 2023: "2029-06-30" },
  rhel: { name: "Red Hat Enterprise Linux", 7: "2024-06-30", 8: "2029-05-31", 9: "2032-05-31", 10: "2035-05-31" },
};
/** { id, name, version, supportEnds (YYYY-MM-DD, or null when not known) } */
function osOf(id, version, pretty) {
  const known = SUPPORT_ENDS[id];
  // 3.18.12 is Alpine 3.18, 10.10 is Debian 10, 9.4 is RHEL 9; Ubuntu and Amazon Linux are whole
  const release = id === "alpine" ? version.split(".").slice(0, 2).join(".") : id === "debian" || id === "rhel" ? version.split(".")[0] : version;
  return { id, name: known ? `${known.name} ${release}` : pretty || `${id} ${version}`.trim(), version, supportEnds: known?.[release] ?? null };
}

// The one file that names the operating system, from a tar read as it arrives. feed() → the system once found, else null
const NAMES = /^(?:\.?\/)?(etc\/os-release|usr\/lib\/os-release|etc\/alpine-release|etc\/debian_version)$/;
function osFinder() {
  let held = Buffer.alloc(0);
  let skip = 0;
  const read = (name, said) => {
    if (name === "etc/alpine-release") return osOf("alpine", said.trim());
    // a testing release says "trixie/sid", and Ubuntu says Debian's name here: os-release comes later
    if (name === "etc/debian_version") return /^\d+(\.\d+)?$/.test(said.trim()) ? osOf("debian", said.trim()) : null;
    const field = Object.fromEntries([...said.matchAll(/^([A-Z_]+)=(?:"([^"]*)"|(.*))$/gm)].map(([, k, a, b]) => [k, a ?? b]));
    return field.ID ? osOf(field.ID, field.VERSION_ID ?? "", field.PRETTY_NAME) : null;
  };
  return (chunk) => {
    if (skip >= chunk.length) {
      skip -= chunk.length;
      return null;
    }
    held = Buffer.concat([held, chunk.subarray(skip)]);
    skip = 0;
    for (;;) {
      if (held.length < 512) return null;
      const size = parseInt(held.toString("latin1", 124, 136).replace(/\0/g, " ").trim() || "0", 8) || 0;
      const name = NAMES.exec(held.toString("utf8", 0, 100).replace(/\0.*$/s, ""))?.[1];
      const padded = Math.ceil(size / 512) * 512;
      // "0" or NUL is a file; Debian's etc/os-release is a link, its target comes later
      if (name && size && size < 65536 && "0\0".includes(String.fromCharCode(held[156]))) {
        if (held.length < 512 + size) return null;
        const os = read(name, held.toString("utf8", 512, 512 + size));
        if (os) return os;
      }
      if (held.length < 512 + padded) {
        skip = 512 + padded - held.length;
        held = Buffer.alloc(0);
        return null;
      }
      held = held.subarray(512 + padded);
    }
  };
}

// AWS signs the address itself: nothing of the role's goes with it
async function download(url, signal) {
  const { protocol, hostname } = new URL(url);
  if (protocol !== "https:" || !/\.amazonaws\.com$/.test(hostname)) throw new Error("not an address of Amazon S3");
  const res = await fetch(url, { signal, redirect: "error" });
  if (!res.ok || !res.body) throw new Error(`Amazon S3 answered ${res.status}`);
  return res;
}
/** The operating system in a layer (gzip), or null when it doesn't say. Stops reading as soon as it is found. */
async function readOs(url, signal) {
  const stop = AbortSignal.any([signal, AbortSignal.timeout(OS_MS)].filter(Boolean));
  const res = await download(url, stop);
  const find = osFinder();
  const source = Readable.fromWeb(res.body);
  const unzip = zlib.createGunzip();
  source.once("error", (err) => unzip.destroy(err));
  source.pipe(unzip);
  let bytes = 0;
  try {
    for await (const part of unzip) {
      const os = find(part);
      if (os) return os;
      bytes += part.length;
      if (bytes > LAYER_BYTES) return null;
    }
    return null;
  } finally {
    source.destroy();
    unzip.destroy();
  }
}
async function readConfig(url, digest, signal) {
  const res = await download(url, signal);
  const body = Buffer.from(await res.arrayBuffer());
  if (body.length > CONFIG_BYTES) throw new Error("the image's config is too large");
  if (`sha256:${crypto.createHash("sha256").update(body).digest("hex")}` !== digest) throw new Error("the image's config isn't the one its manifest names");
  return JSON.parse(body.toString("utf8"));
}

// A name that holds a secret; a public key's id (GPG_KEY), a file's path (…_FILE) or a switch isn't one
const SECRET_NAME = /(?:^|_)(?:PASS|PASSWD|PASSWORD|PASSPHRASE|SECRET|SECRETS|TOKEN|APIKEY|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|ENCRYPTION_KEY|CREDENTIALS?)(?:_(?!FILE$|PATH$|URL$|URI$|NAME$|ID$|ARN$|TTL$|EXPIRY$)[A-Z0-9]+)?$/i;
const AWS_KEY = /\b(?:AKIA|ASIA)[A-Z2-7]{16}\b/;
const holdsSecret = (name, value) => Boolean(value) && !/^(?:true|false|\d{1,5})$|^\$/i.test(value) && (SECRET_NAME.test(name) || AWS_KEY.test(value));
const MASK = "••••";
/** No secret's value in what an instruction says: NAME=value with a secret's name, and AWS access keys */
const masked = (said) =>
  said
    .replace(/\b([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;&|]+)/g, (all, name, value) => (holdsSecret(name, value.replace(/^["']|["']$/g, "")) ? `${name}=${MASK}` : all))
    .replace(new RegExp(AWS_KEY, "g"), MASK);

const instructionOf = (by = "") => {
  const said = by.replace(/^\/bin\/sh -c #\(nop\)\s*/, "").replace(/\s*# buildkit$/, "").replace(/^\|\d+ (?:\S+=\S* )*/, "").trim();
  return masked(/^\/bin\/sh -c /.test(said) ? `RUN ${said.slice(11).trim()}` : said).replace(/\s+/g, " ");
};

/**
 * An image's config and manifest → { platform, user, ports, healthcheck, createdAt, baseName, source,
 * layers: [{ what, bytes, from: "base"|"app", digest, diffId }], secrets: [{ name, from }], add, update }.
 * from: the layers before the last CMD or ENTRYPOINT that more layers follow came with the image it was built on.
 */
function describe(config, manifest, { reveal = false } = {}) {
  // A secret's value never leaves this function, unless its caller asks (reveal): a developer's own machine,
  // where the owner checks that what was found is the key that was planted (2026-12-23). Never in production.
  const shown = (value) => (reveal ? { value: String(value).slice(0, 300) } : {});
  const c = config.config ?? {};
  const history = (config.history ?? []).map((h) => ({ said: instructionOf(h.created_by || h.comment), empty: h.empty_layer === true }));
  const full = history.filter((h) => !h.empty);
  const layers = manifest.layers ?? [];
  // a history that doesn't match its layers one by one names none of them
  const named = full.length === layers.length;
  const last = history.findLastIndex((h) => !h.empty);
  const end = history.slice(0, Math.max(last, 0)).findLastIndex((h) => /^(?:CMD|ENTRYPOINT)\b/.test(h.said));
  const base = named ? history.slice(0, end + 1).filter((h) => !h.empty).length : 0;
  const env = (c.Env ?? []).map((e) => [e.slice(0, e.indexOf("=")), e.slice(e.indexOf("=") + 1)]);
  const labels = c.Labels ?? {};
  const secrets = [
    ...env.filter(([k, v]) => holdsSecret(k, v)).map(([name, v]) => ({ name, from: "ENV", ...shown(v) })),
    ...Object.entries(labels).filter(([k, v]) => holdsSecret(k, String(v))).map(([name, v]) => ({ name: name.slice(0, 100), from: "LABEL", ...shown(String(v)) })),
  ];
  // a build argument or an inline value left in the history
  for (const h of config.history ?? [])
    for (const [, name, value] of String(h.created_by ?? "").matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;&|]+)/g))
      if (holdsSecret(name, value.replace(/^["']|["']$/g, "")) && !secrets.some((s) => s.name === name)) secrets.push({ name, from: "HISTORY", ...shown(value.replace(/^["']|["']$/g, "")) });
  return {
    platform: [config.os, config.architecture, config.variant].filter(Boolean).join("/"),
    user: String(c.User ?? ""),
    ports: Object.keys(c.ExposedPorts ?? {}),
    healthcheck: Boolean(c.Healthcheck?.Test?.length && c.Healthcheck.Test[0] !== "NONE"),
    createdAt: config.created ?? null,
    baseName: labels["org.opencontainers.image.base.name"] ?? null,
    source: labels["org.opencontainers.image.source"] ?? null,
    layers: layers.map((l, n) => ({ what: (named ? full[n].said : "").slice(0, TEXT), bytes: l.size ?? 0, from: n < base ? "base" : "app", digest: l.digest, diffId: config.rootfs?.diff_ids?.[n] ?? null })),
    secrets,
    // of your own layers: the base image's first layer is always an ADD
    add: named && full.slice(Math.max(base, 1)).some((h) => /^ADD\b/.test(h.said)),
    update: named && full.some((h) => /^RUN (?:apt-get|apt|apk|yum|dnf) (?:-\S+ )*update$/.test(h.said)),
  };
}

module.exports = { describe, readConfig, readOs, osFinder, osOf, masked, holdsSecret };
