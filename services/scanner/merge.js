"use strict";

// What FactStone's scanners say about one image, as one answer: Syft's package list (with licenses and the system), what Grype
// finds known vulnerable in it, and the secrets Gitleaks finds in its files. Each finding names the advisory it comes from, so
// every line can be checked against its source, and what nobody rates is listed apart, not hidden.
const { osOf } = require("../../connector/provider/aws/imageDetail");

const RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const rated = (s) => (RANK[String(s ?? "").toUpperCase()] ? String(s).toUpperCase() : null);
const number = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const text = (v, max) => String(v ?? "").slice(0, max);
// an advisory link is shown as a link: only a web address is kept
const web = (u) => (/^https:\/\//.test(String(u ?? "")) ? String(u) : null);
// Grype lists every score it knows: the advisory's own CVSS 3 or 4 first, an old CVSS 2 only when nothing else exists
function score(list) {
  const all = list.map((c) => ({ n: number(c.metrics?.baseScore), old: String(c.version ?? "").startsWith("2"), primary: c.type === "Primary" })).filter((c) => c.n !== null);
  const pick = [all.filter((c) => !c.old && c.primary), all.filter((c) => !c.old), all].find((l) => l.length);
  return pick ? Math.max(...pick.map((c) => c.n)) : null;
}
const OS_TYPES = new Set(["deb", "rpm", "apk", "alpm", "debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "suse", "photon", "wolfi", "chainguard", "cbl-mariner", "azurelinux"]);
const typeOf = (type) => (OS_TYPES.has(type) ? "OS" : String(type ?? "").toUpperCase());
const isCve = (id) => /^CVE-/.test(id);

function fromGrype(report) {
  const out = [];
  for (const m of report?.matches ?? []) {
    const v = m.vulnerability ?? {};
    const a = m.artifact ?? {};
    const related = m.relatedVulnerabilities ?? [];
    const names = [...new Set([v.id, ...related.map((r) => r.id)].filter(Boolean))];
    // a CVE is the name everyone can look up
    // and one advisory of a distribution (ALAS, ELSA) can cover several: each is a finding of its own
    const cves = isCve(v.id) ? [v.id] : names.filter(isCve);
    const cvss = score([...(v.cvss ?? []), ...related.flatMap((r) => r.cvss ?? [])]);
    const epss = v.epss?.[0] ?? related.flatMap((r) => r.epss ?? [])[0];
    for (const id of cves.length ? cves : [v.id]) out.push({
      id, aliases: names.filter((n) => n !== id && (cves.length < 2 || !isCve(n))), package: a.name, installed: a.version ?? "", purl: a.purl ?? null, path: a.locations?.[0]?.path ?? null,
      // "" says no fix exists; the advisory's own word for why is kept as status
      fixed: (v.fix?.versions ?? []).join(", "), status: v.fix?.state ?? null, severity: rated(v.severity), type: typeOf(a.type),
      cvss, about: text(v.description || related[0]?.description, 240), url: web(v.dataSource), layer: a.locations?.[0]?.layerID ?? null, publishedAt: null,
      epss: epss ? { score: number(epss.epss), percentile: number(epss.percentile), date: epss.date ?? null } : null,
      // the day the fix was first seen in the distribution's own feed
      fixedAt: v.fix?.available?.[0]?.date ?? null,
      source: { engine: "GRYPE", name: v.namespace ?? null, url: web(v.dataSource), severityFrom: null, said: v.severity ?? null, cvss, match: m.matchDetails?.[0]?.type ?? null, constraint: m.matchDetails?.[0]?.found?.versionConstraint ?? null },
    });
  }
  return out;
}

const day = () => new Date().toISOString().slice(0, 10);
/** Syft's list → { os, packages }. A server's comes as CycloneDX, which FactStone wrote itself (inventory.js bom). */
function fromSyft(list) {
  const system = (id, version) => {
    const ends = id && version ? osOf(id, version).supportEnds : null;
    return id ? { family: id, version: version || null, endOfLife: Boolean(ends && ends < day()) } : null;
  };
  if (list.components) {
    const os = list.components.find((c) => c.type === "operating-system");
    return { os: system(os?.name, os?.version), packages: list.components.filter((c) => c !== os).map((c) => ({ name: c.name, version: c.version, type: "OS", purl: c.purl ?? null, licenses: [], layer: null })) };
  }
  const order = new Map((list.source?.metadata?.layers ?? []).map((l, n) => [l.digest, n]));
  // the first layer that has it is the one it came with: a later one only wrote the package database again
  const cameWith = (a) => (a.locations ?? []).map((l) => l.layerID).filter((id) => order.has(id)).sort((x, y) => order.get(x) - order.get(y))[0] ?? null;
  // Syft names a license it can't tell by the SHA-256 of its text: that is no name
  const licenses = (a) => [...new Set((a.licenses ?? []).map((l) => l.spdxExpression || l.value).filter((l) => l && !l.startsWith("sha256:")))];
  return {
    os: system(list.distro?.id, list.distro?.versionID || list.distro?.version),
    packages: (list.artifacts ?? []).map((a) => ({ name: a.name, version: a.version ?? "", type: typeOf(a.type), purl: a.purl || null, licenses: licenses(a), layer: cameWith(a) })),
  };
}

// "Detected a Generic API Key, potentially exposing …" → "Generic API Key"
const titleOf = (x) => {
  const said = String(x.Description ?? "").replace(/^(?:[A-Z][a-z]+ (?:an? |the )(?:possible |potential )?)/, "").replace(/^pattern that (?:may|could) (?:indicate|resemble) (?:an? )?/, "").split(/[,.]| which | potentially /)[0].trim();
  return text(said ? said[0].toUpperCase() + said.slice(1) : x.RuleID, 160);
};
/** Gitleaks' answer → each secret once for each file: { rule, title, file, line, layer }. layers: the layers' ids by number, as engines.js named their files. */
function fromGitleaks(list, layers = []) {
  const seen = new Set();
  return list.flatMap((x) => {
    const [, n, inner] = /^\/in\/(\d+)\.tar(?:\.gz|\.zst)?!(.*)$/.exec(x.File) ?? [];
    const file = n === undefined ? x.File.replace(/^\/in\//, "") : `/${inner.replace(/^(?:\.?\/)+/, "")}`;
    const key = `${n} ${file} ${x.StartLine} ${x.RuleID}`;
    if (seen.has(key)) return [];
    seen.add(key);
    return [{ rule: x.RuleID, category: null, severity: null, title: titleOf(x), file, line: x.StartLine ?? null, layer: n === undefined ? null : (layers[n] ?? null) }];
  });
}

/**
 * merge({ grype, syft, gitleaks, layers }) → { os, packages, secrets, findings, unrated, left, agreement }.
 * A finding: one vulnerability in one package; fixed: the version that fixes it, "" when the advisory says there is none.
 * A scanner that didn't run (null) leaves its part null, not empty: nobody looked.
 */
function merge({ grype, syft, gitleaks = null, layers = [] }) {
  const { os, packages } = syft ? fromSyft(JSON.parse(syft)) : { os: null, packages: null };
  const byKey = new Map();
  for (const f of fromGrype(grype)) {
    if (!f.id || !f.package) continue;
    // the same package in two places, or the same flaw by an advisory's own name and its CVE, is one finding
    const key = `${f.id} ${f.package} ${f.installed}`;
    const held = byKey.get(key);
    if (!held) byKey.set(key, f);
    else Object.assign(held, { aliases: [...new Set([...held.aliases, ...f.aliases])], ...((RANK[f.severity] ?? 0) > (RANK[held.severity] ?? 0) && { severity: f.severity, cvss: f.cvss ?? held.cvss }), ...(!held.fixed && f.fixed && { fixed: f.fixed, status: f.status }) });
  }
  // Grype names the layer that last wrote the package database, not the one that brought the package: Syft's list knows
  const cameWith = new Map((packages ?? []).map((p) => [`${p.name} ${p.version}`, p.layer]));
  const all = [...byKey.values()].map(({ source, ...f }) => ({ ...f, layer: f.type === "OS" ? (cameWith.get(`${f.package} ${f.installed}`) ?? null) : f.layer, sources: [source], foundBy: [source.engine] }));
  const findings = all.filter((f) => f.severity).sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.id.localeCompare(b.id) || a.package.localeCompare(b.package));
  const left = all.filter((f) => !f.severity);
  return {
    os, packages, secrets: gitleaks && fromGitleaks(gitleaks, layers), findings,
    // nobody rates these ("Negligible", "Unknown", an advisory that isn't a flaw): listed apart, not hidden
    unrated: left.length,
    left: left.map((f) => ({ id: f.id, package: f.package, installed: f.installed, cvss: f.cvss ?? null, said: f.sources.map((s) => ({ engine: s.engine, said: s.said })) })),
    agreement: { both: 0, trivyOnly: 0, grypeOnly: findings.length, ran: [grype && "GRYPE", gitleaks && "GITLEAKS"].filter(Boolean) },
  };
}

module.exports = { merge, fromGrype, fromSyft, fromGitleaks };
