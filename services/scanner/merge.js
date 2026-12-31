"use strict";

// What FactStone's two scanners say about one image, as one answer. Trivy reads the image itself; Grype
// matches the package list Syft reads from it; each has its own advisory database. A finding names which
// of them found it and the advisory it comes from, so every line can be checked against its source.
// No finding is dropped: what only one of them finds is kept and says so, and what neither rates is listed apart.
const RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const rated = (s) => (RANK[String(s ?? "").toUpperCase()] ? String(s).toUpperCase() : null);
const number = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const text = (v, max) => String(v ?? "").slice(0, max);
// an advisory link is shown as a link: only a web address is kept
const web = (u) => (/^https:\/\//.test(String(u ?? "")) ? String(u) : null);
// Debian and RPM put an epoch in front ("1:2.33"): one scanner may leave it out
const bare = (version) => String(version ?? "").replace(/^\d+:/, "");
// Trivy keeps a package's version in parts: put together as the package manager writes it (1:2.28-10)
const full = (p) => `${p.Epoch ? `${p.Epoch}:` : ""}${p.Version ?? ""}${p.Release ? `-${p.Release}` : ""}`;
const keyOf = (id, name, version) => `${id} ${name} ${bare(version)}`;
// the two name a language package differently (Maven's group, Go's "v"); its purl without qualifiers is the same in both
// checked on real Debian and Alpine images with Node, Python, Java and Go packages: no finding twice; what only one of them finds there is a package the other does not list or match
const nameOf = (f) => (f.type === "OS" || !f.purl ? f.package : String(f.purl).split("?")[0].replace(/@.*$/, "").toLowerCase());
const versionOf = (f) => (f.type === "OS" ? f.installed : String(f.installed ?? "").replace(/^(v|go)(?=\d)/, ""));
// Grype lists every score it knows: the advisory's own CVSS 3 or 4 first, an old CVSS 2 only when nothing else exists
function score(list) {
  const all = list.map((c) => ({ n: number(c.metrics?.baseScore), old: String(c.version ?? "").startsWith("2"), primary: c.type === "Primary" })).filter((c) => c.n !== null);
  const pick = [all.filter((c) => !c.old && c.primary), all.filter((c) => !c.old), all].find((l) => l.length);
  return pick ? Math.max(...pick.map((c) => c.n)) : null;
}
const OS_TYPES = new Set(["deb", "rpm", "apk", "debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "suse", "photon", "wolfi", "chainguard", "cbl-mariner", "azurelinux"]);

function fromTrivy(report) {
  const out = [];
  for (const r of report?.Results ?? [])
    for (const v of r.Vulnerabilities ?? []) {
      const cvss = Object.values(v.CVSS ?? {}).map((c) => number(c.V40Score) ?? number(c.V3Score) ?? number(c.V2Score)).filter((n) => n !== null);
      const own = (v.CVSS?.[v.SeveritySource] && (number(v.CVSS[v.SeveritySource].V40Score) ?? number(v.CVSS[v.SeveritySource].V3Score))) ?? (cvss.length ? Math.max(...cvss) : null);
      out.push({
        id: v.VulnerabilityID, aliases: v.VendorIDs ?? [], package: v.PkgName, installed: v.InstalledVersion ?? "", purl: v.PkgIdentifier?.PURL ?? null, path: v.PkgPath ?? null,
        // "" says no fix exists; the advisory's own word for why is kept as status
        fixed: v.FixedVersion ?? "", status: v.Status ?? null, severity: rated(v.Severity), type: r.Class === "os-pkgs" ? "OS" : (r.Type ?? "").toUpperCase(),
        cvss: own,
        about: text(v.Title || v.Description, 240), url: web(v.PrimaryURL), layer: v.Layer?.DiffID ?? null, publishedAt: v.PublishedDate ?? null,
        source: { engine: "TRIVY", name: v.DataSource?.Name ?? null, url: web(v.DataSource?.URL), severityFrom: v.SeveritySource ?? null, said: v.Severity ?? null, cvss: own },
      });
    }
  return out;
}

function fromGrype(report) {
  const out = [];
  for (const m of report?.matches ?? []) {
    const v = m.vulnerability ?? {};
    const a = m.artifact ?? {};
    const related = (m.relatedVulnerabilities ?? []).map((r) => r.id).filter((id) => id && id !== v.id);
    const cvss = score([...(v.cvss ?? []), ...(m.relatedVulnerabilities ?? []).flatMap((r) => r.cvss ?? [])]);
    const epss = v.epss?.[0] ?? (m.relatedVulnerabilities ?? []).flatMap((r) => r.epss ?? [])[0];
    out.push({
      id: v.id, aliases: related, package: a.name, installed: a.version ?? "", purl: a.purl ?? null, path: a.locations?.[0]?.path ?? null,
      fixed: (v.fix?.versions ?? []).join(", "), status: v.fix?.state ?? null, severity: rated(v.severity), type: OS_TYPES.has(a.type) ? "OS" : String(a.type ?? "").toUpperCase(),
      cvss, about: text(v.description || m.relatedVulnerabilities?.[0]?.description, 240), url: web(v.dataSource),
      layer: a.locations?.[0]?.layerID ?? null, publishedAt: null,
      epss: epss ? { score: number(epss.epss), percentile: number(epss.percentile), date: epss.date ?? null } : null,
      // the day the fix was first seen in the distribution's own feed
      fixedAt: v.fix?.available?.[0]?.date ?? null,
      source: { engine: "GRYPE", name: v.namespace ?? null, url: web(v.dataSource), severityFrom: null, said: v.severity ?? null, cvss, match: m.matchDetails?.[0]?.type ?? null, constraint: m.matchDetails?.[0]?.found?.versionConstraint ?? null },
    });
  }
  return out;
}

/**
 * merge({ trivy, grype }) → { os, packages, licenses, secrets, findings, unrated, agreement }.
 * A finding: one vulnerability in one package. severity is the higher of what the two say (each one's own word is in sources);
 * fixed: the version that fixes it, "" when the advisory says there is none.
 * A scanner that didn't run (null) leaves its part out; findings then name the one that did.
 */
function merge({ trivy, grype }) {
  const byKey = new Map();
  const add = (f) => {
    // the same flaw under an advisory's own name (DSA, GHSA) and its CVE is one finding
    const names = [f.id, ...f.aliases];
    const keys = names.map((id) => keyOf(id, nameOf(f), versionOf(f)));
    // one advisory of a distribution (ALAS, ELSA) can cover several CVEs: it is the other scanner's word on each of them
    const hits = keys.filter((k) => byKey.has(k));
    if (!hits.length) return void byKey.set(keys[0], { ...f, aliases: [...new Set(f.aliases)], sources: [f.source], source: undefined });
    for (const key of hits) join(byKey.get(key), f, names);
  };
  const join = (held, f, names) => {
    if (held.sources.some((s) => s.engine === f.source.engine)) return;
    held.sources.push(f.source);
    held.aliases = [...new Set([...held.aliases, ...names].filter((id) => id !== held.id))];
    // a CVE is the name everyone can look up
    if (!/^CVE-/.test(held.id) && /^CVE-/.test(f.id)) Object.assign(held, { id: f.id, aliases: [...new Set([held.id, ...held.aliases].filter((id) => id !== f.id))] });
    // the score shown goes with the rating shown: both are the same scanner's
    if ((RANK[f.severity] ?? 0) > (RANK[held.severity] ?? 0)) Object.assign(held, { severity: f.severity, cvss: f.cvss ?? held.cvss });
    // a fix one of them knows comes with that one's status: "will not fix" beside a fixed version would contradict itself
    if (!held.fixed && f.fixed) Object.assign(held, { fixed: f.fixed, status: f.status ?? held.status });
    for (const k of ["status", "cvss", "about", "url", "layer", "purl", "path", "publishedAt", "epss", "fixedAt"]) if ((held[k] === null || held[k] === undefined || held[k] === "") && f[k]) held[k] = f[k];
  };
  for (const f of [...fromTrivy(trivy), ...fromGrype(grype)]) if (f.id && f.package) add(f);

  const all = [...byKey.values()].map(({ source: _s, ...f }) => ({ ...f, epss: f.epss ?? null, fixedAt: f.fixedAt ?? null, foundBy: f.sources.map((s) => s.engine).sort() }));
  const findings = all.filter((f) => f.severity).sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.id.localeCompare(b.id) || a.package.localeCompare(b.package));
  const both = findings.filter((f) => f.foundBy.length === 2).length;
  const only = (engine) => findings.filter((f) => f.foundBy.length === 1 && f.foundBy[0] === engine).length;

  // what only Trivy reads from the image's files is null, not empty, when Trivy didn't run: nobody looked
  const packages = !trivy ? null : (trivy?.Results ?? []).flatMap((r) => (r.Packages ?? []).map((p) => ({ name: p.Name, version: full(p), type: r.Class === "os-pkgs" ? "OS" : (r.Type ?? "").toUpperCase(), purl: p.Identifier?.PURL ?? null, licenses: p.Licenses ?? [], layer: p.Layer?.DiffID ?? null })));
  // Trivy names the image itself, "/in" here, for a secret in its own config: no file and no layer, and said once although ENV and build history both hold it
  const own = (r, s) => trivy.ArtifactType === "container_image" && r.Target === trivy.ArtifactName && !s.Layer?.DiffID;
  const secrets = !trivy ? null : (trivy.Results ?? []).flatMap((r) => (r.Secrets ?? []).filter((s, n, all) => !own(r, s) || all.findIndex((x) => x.RuleID === s.RuleID && own(r, x)) === n).map((s) => ({ rule: s.RuleID, category: s.Category ?? null, severity: rated(s.Severity), title: text(s.Title, 160), file: own(r, s) ? "the image's settings (ENV or build history)" : r.Target, line: own(r, s) ? null : (s.StartLine ?? null), layer: s.Layer?.DiffID ?? null })));
  const os = trivy?.Metadata?.OS ? { family: trivy.Metadata.OS.Family ?? null, version: trivy.Metadata.OS.Name ?? null, endOfLife: trivy.Metadata.OS.EOSL === true } : null;
  // Grype names the layer that last wrote the package database, not the one that brought the package: Trivy's package list knows
  const cameWith = new Map((packages ?? []).filter((p) => p.type === "OS").map((p) => [p.name, p.layer]));
  for (const f of all) if (f.type === "OS" && f.foundBy.length === 1 && f.foundBy[0] === "GRYPE") f.layer = cameWith.get(f.package) ?? null;
  const left = all.filter((f) => !f.severity);
  return {
    os, packages, secrets, findings,
    // neither rates these (Grype's "Negligible" or "Unknown", an advisory that isn't a flaw): listed apart, not hidden
    unrated: left.length,
    left: left.map((f) => ({ id: f.id, package: f.package, installed: f.installed, cvss: f.cvss ?? null, said: f.sources.map((s) => ({ engine: s.engine, said: s.said })) })),
    agreement: { both, trivyOnly: only("TRIVY"), grypeOnly: only("GRYPE"), ran: [trivy && "TRIVY", grype && "GRYPE"].filter(Boolean) },
  };
}

module.exports = { merge, fromTrivy, fromGrype };
