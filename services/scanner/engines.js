"use strict";

// FactStone's own image scanners, each run in its own container from an image pinned by digest (a tag
// can be moved to other code, as happened to a well-known scanner in March 2026; a digest can't).
// A scan runs with no network, no capabilities, a read-only root and as an unprivileged user: an image
// under scan is someone else's files, and is only ever read, never run.
// Grype finds known vulnerabilities, in the package list Syft reads (licenses too); Gitleaks finds secrets in files. Checkov reads
// a repository's infrastructure files, in a build only: an image in a registry has none.
// shortcut: the engines run through Docker on the worker's host; ship them as binaries in the worker's own image when production has no Docker socket
const { spawn, spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const ENGINES = {
  gitleaks: { name: "Gitleaks", version: "8.30.1", image: "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f" },
  syft: { name: "Syft", version: "1.57.2", image: "ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a" },
  grype: { name: "Grype", version: "0.122.1", image: "ghcr.io/anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c" },
  checkov: { name: "Checkov", version: "3.4.20", image: "bridgecrew/checkov@sha256:1c5f618d66e66483f015ece1beded362239ab77ac9de6841a3c89c44b2dadfb3" },
};
const home = () => process.env.SCANNER_DIR || path.join(os.homedir(), ".cache", "factstone-scanner");
const SCAN_MS = 15 * 60 * 1000;
const UPDATE_MS = 30 * 60 * 1000;
const OUTPUT = 8000;
// an answer larger than this isn't parsed: package names and paths come from the image, and could be made huge
const MAX_ANSWER = 200 * 1024 * 1024;

const running = new Set();
let halted = false;
/** For a process that is ending: stops what runs now, and starts nothing more (Docker would make a removed folder again, as root). */
function stop() {
  halted = true;
  if (running.size) spawnSync("docker", ["kill", ...running], { stdio: "ignore", timeout: 5000 });
}
function run(args, ms) {
  if (halted) return Promise.reject(Object.assign(new Error("the scan was stopped"), { code: "SCAN_FAILED" }));
  return new Promise((resolve, reject) => {
    // named, so the container itself can be stopped: killing the docker command alone leaves it running
    const name = `fs-scan-${crypto.randomUUID()}`;
    let late = false;
    running.add(name);
    const child = spawn("docker", [args[0], "--name", name, ...args.slice(1)], { stdio: ["ignore", "pipe", "pipe"] });
    let said = "";
    const hear = (chunk) => (said = (said + chunk).slice(-OUTPUT));
    child.stdout.on("data", hear);
    child.stderr.on("data", hear);
    const timer = setTimeout(() => {
      late = true;
      spawn("docker", ["kill", name], { stdio: "ignore" }).on("error", () => {});
      child.kill("SIGKILL");
    }, ms);
    child.on("error", (err) => (clearTimeout(timer), reject(Object.assign(new Error(err.code === "ENOENT" ? "Docker isn't installed on the scanner's host" : err.message), { code: "SCANNER_UNAVAILABLE" }))));
    child.on("close", (status, signal) => {
      clearTimeout(timer);
      running.delete(name);
      if (status === 0) return resolve(said);
      reject(Object.assign(new Error(late || signal ? "the scanner took too long" : said.trim().split("\n").slice(-3).join(" ").slice(0, 500) || `exit ${status}`), { code: late || signal ? "SCAN_TIMEOUT" : "SCAN_FAILED" }));
    });
  });
}

// what every engine container gets; network only to download an advisory database
const box = ({ network = false }) => {
  if (process.getuid() === 0) throw Object.assign(new Error("the scanner doesn't run as root"), { code: "SCANNER_UNAVAILABLE" });
  return [
    "run", "--rm", "--network", network ? "bridge" : "none", "--user", `${process.getuid()}:${process.getgid()}`,
    "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "3g", "--memory-swap", "3g", "--cpus", "2",
    "--tmpfs", "/tmp:noexec,mode=1777,size=2g", "-e", "HOME=/tmp",
  ];
};
const mount = (from, to, readOnly) => ["-v", `${from}:${to}${readOnly ? ":ro" : ""}`];
const cache = (engine) => path.join(home(), "db", engine);
// only a database download may write the cache: while an image is read it is read-only, so one account's image can't change what every account is matched against
const GRYPE_ENV = ["-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", "-e", "GRYPE_DB_CACHE_DIR=/cache"];
// Gitleaks' own rules, without what a system and other people's packages bring (test keys, headers). Given by FactStone, so that a
// file of the same name in what is scanned can't switch a rule off. In an image only: a repository's own lib/ is its own code
const SECRET_RULES = String.raw`title = "FactStone"
[extend]
useDefault = true
[[allowlists]]
description = "an image's operating system"
paths = ['''\.tar(\.gz|\.zst)?!(\./)?(usr/(share|lib|lib64|libexec|bin|sbin|src)|usr/(local/)?include|lib|lib64|bin|sbin|var/cache|var/lib/(dpkg|apt|rpm|dnf|yum))/''']
[[allowlists]]
description = "the self-signed key Debian makes for tests: nobody trusts it"
paths = ['''\.tar(\.gz|\.zst)?!(\./)?etc/ssl/private/ssl-cert-snakeoil\.key$''']
[[allowlists]]
description = "other people's packages"
paths = ['''(^|/)(node_modules|site-packages|dist-packages|\.yarn|go/pkg/mod)/''', '''(^|/)(gems|specifications)/[^/]+-[0-9]''']
`;
// the systems Grype has advisories for, by the name they give themselves (grype db providers, 2027-01-01)
const KNOWN_SYSTEMS = new Set(["alpine", "amzn", "almalinux", "arch", "azurelinux", "centos", "chainguard", "debian", "echo", "fedora", "mariner", "minimos", "ol", "photon", "rhel", "rocky", "sles", "ubuntu", "wolfi"]);
const json = async (file) => {
  if ((await fs.promises.stat(file)).size > MAX_ANSWER) throw Object.assign(new Error("the scanner's answer is too large to read"), { code: "SCAN_FAILED" });
  return JSON.parse(await fs.promises.readFile(file, "utf8"));
};

const folders = () => fs.promises.mkdir(cache("grype"), { recursive: true });
/** Downloads today's advisory database. → databases() */
async function update() {
  await folders();
  await run([...box({ network: true }), ...GRYPE_ENV, ...mount(cache("grype"), "/cache"), ENGINES.grype.image, "db", "update", "-q"], UPDATE_MS);
  return databases();
}

/** { grype: { built, from, schema } }, null until it was downloaded. Read from the engine itself. */
async function databases() {
  // made here: Docker would make a missing one as root, and no download could be written to it
  await folders();
  const grype = await run([...box({}), ...GRYPE_ENV, "-e", "GRYPE_DB_AUTO_UPDATE=false", ...mount(cache("grype"), "/cache", true), ENGINES.grype.image, "db", "status", "-o", "json"], 60000).then((said) => JSON.parse(said.slice(said.indexOf("{"))), () => null);
  return { grype: grype?.built ? { built: grype.built, from: String(grype.from ?? "").split("?")[0] || null, schema: grype.schemaVersion ?? null } : null };
}

const grypeOn = (out) => [...box({}), ...GRYPE_ENV, "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_DB_VALIDATE_AGE=false", ...mount(cache("grype"), "/cache", true), ...mount(out, "/out"), ENGINES.grype.image, "sbom:/out/syft.json", "-o", "json", "--file", "/out/grype.json", "-q"];

/**
 * An image's layers as Gitleaks reads them: it opens an archive only by its name, and a layout names its layers by digest alone,
 * so without this it says "no leaks" of every image. → the layers' ids, in the order of their files. Hard links: nothing is copied.
 */
async function layersOf(dir, to) {
  const blob = (digest) => path.join(dir, "blobs", ...digest.split(":"));
  const read = async (digest) => JSON.parse(await fs.promises.readFile(blob(digest), "utf8"));
  const [entry] = JSON.parse(await fs.promises.readFile(path.join(dir, "index.json"), "utf8")).manifests;
  let manifest = await read(entry.digest);
  if (manifest.manifests) manifest = await read(manifest.manifests.find((m) => m.platform?.os !== "unknown" && fs.existsSync(blob(m.digest))).digest);
  await fs.promises.mkdir(to);
  for (const [n, layer] of manifest.layers.entries()) {
    const file = await fs.promises.open(blob(layer.digest));
    const { buffer } = await file.read(Buffer.alloc(4), 0, 4, 0).finally(() => file.close());
    const kind = buffer[0] === 0x1f && buffer[1] === 0x8b ? "tar.gz" : buffer.readUInt32LE(0) === 0xfd2fb528 ? "tar.zst" : "tar";
    await fs.promises.link(blob(layer.digest), path.join(to, `${n}.${kind}`));
  }
  return (await read(manifest.config.digest)).rootfs?.diff_ids ?? [];
}

/**
 * scan(dir, out): dir is an OCI layout (read-only to the engines), out an empty folder for their answers, on the same disk.
 * → { grype, gitleaks, layers (their ids, by number), syft (Syft's own package list), errors: { engine: message } }.
 * One engine failing leaves the other's answer; all failing throws.
 */
// need: what is looked for; what isn't doesn't run (a build whose policies are off). say: hears what runs now
async function scan(dir, out, files = false, need = { vulns: true, secrets: true, licenses: true, packages: true }, say = async () => {}) {
  // before any mount: Docker makes a missing folder as root, and a download after this scan couldn't write beside it
  await folders();
  const errors = {};
  const tried = (engine, work) => work.catch((err) => void (errors[engine] = err.message));
  const list = need.vulns || need.licenses || need.packages;
  let layers = [];
  if (need.secrets) await say("Gitleaks looks for secrets");
  if (need.secrets) await tried("gitleaks", (async () => {
    const at = path.join(out, "layers");
    if (!files) layers = await layersOf(dir, at);
    await run([...box({}), "-e", `GITLEAKS_CONFIG_TOML=${SECRET_RULES}`, ...mount(files ? dir : at, "/in", true), ...mount(out, "/out"), ENGINES.gitleaks.image, "dir", "/in",
      // the values are hidden in its answer too; and nothing in what is scanned can have a finding left out
      "--redact", "--ignore-gitleaks-allow", "-i", "/nowhere", "--max-archive-depth", "1", "--no-banner", "--no-color", "-f", "json", "-r", "/out/gitleaks.json", "--exit-code", "0"], SCAN_MS);
  })());
  if (list) await say(`Syft lists the installed packages${need.licenses ? " and their licenses" : ""}${need.vulns ? ", and Grype checks each one for known vulnerabilities" : ""}`);
  if (list) await tried("syft", run([...box({}), "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", ...mount(dir, "/in", true), ...mount(out, "/out"), ENGINES.syft.image, "scan", files ? "dir:/in" : "oci-dir:/in",
    // deep: a package is listed with the layer it came in, not only the last one that wrote the package database
    // and of a folder, what is installed in node_modules too: by itself Syft looks there in images alone, and a folder without a lock file looked clean
    ...(files ? ["--select-catalogers", "+javascript-package-cataloger"] : ["--scope", "deep-squashed"]), "-o", "syft-json=/out/syft.json", "-q"], SCAN_MS));
  if (need.vulns && !errors.syft) await tried("grype", run(grypeOn(out), SCAN_MS));
  return { ...(await read(out, errors, { grype: need.vulns, gitleaks: need.secrets, syft: list })), layers };
}

const FILE_KINDS = ["terraform", "cloudformation", "kubernetes", "helm", "dockerfile", "github_actions"];
/**
 * The infrastructure files in dir, held to these of Checkov's checks → { found: [{ id, file, line, resource, skipped }], unread: [file], passed: how many held }.
 * skipped: the reason a comment in the file gives for leaving the check out; it is told, and doesn't count as fixed.
 */
async function infra(dir, out, checks) {
  const answer = path.join(out, "results_json.json");
  // --directory=: written as two words, Checkov also takes its settings from a file in that folder, and a repository could switch its own checks off
  await run([...box({}), "-w", "/tmp", ...mount(dir, "/in", true), ...mount(out, "/out"), ENGINES.checkov.image, "--directory=/in", "-o", "json", "--output-file-path", "/out", "--soft-fail", "--compact", "--skip-download",
    "--framework", ...FILE_KINDS, "--check", checks.join(",")], 5 * 60 * 1000);
  // one answer for each kind of file; with none of them, one without results
  const kinds = [await json(answer)].flat();
  const all = (key) => kinds.flatMap((k) => (k.results?.[key] ?? []).map((of) => ({ of, helm: k.check_type === "helm" })));
  const told = ({ of: c, helm }) => {
    const parts = String(c.file_path ?? "").split("/").filter(Boolean);
    // Helm writes a chart out under its own name (chart/<name>/templates/…): the repository has no such folder, and other lines
    const n = helm ? parts.findIndex((_, i) => fs.existsSync(path.join(dir, ...parts.toSpliced(i, 1)))) : -1;
    return { id: c.check_id, file: (n < 0 ? parts : parts.toSpliced(n, 1)).join("/"), line: helm ? null : (c.file_line_range?.[0] ?? null), resource: c.resource ?? null, skipped: c.check_result?.suppress_comment ?? null };
  };
  return { found: [...all("failed_checks"), ...all("skipped_checks")].map(told), unread: [...new Set(all("parsing_errors").map(({ of }) => String(of).replace(/^\/in\//, "")))], passed: kinds.reduce((n, k) => n + (k.summary?.passed ?? 0), 0) };
}

/** A folder of files (a Lambda function's code, unzipped) → the same answer as scan(). */
const scanFiles = (dir, out) => scan(dir, out, true);

/** A zip's files written under dir (it exists and is empty), inside a container with no network: the archive is someone else's, and is never opened on the host. */
async function unzip(zip, dir) {
  await run([...box({}), ...mount(zip, "/in.zip", true), ...mount(dir, "/files"), "--entrypoint", "unzip", ENGINES.gitleaks.image, "-q", "-o", "/in.zip", "-d", "/files"], 2 * 60 * 1000);
}

/** The same image's stored package list matched against today's database, without the image. out holds syft.json. */
async function rematch(out) {
  await run(grypeOn(out), SCAN_MS);
  return read(out, {}, { grype: true, syft: true });
}

/** A server's software, as its inventory lists it ({ platform, version, apps }), matched by Grype → the same answer as scan(), and unmatched: names no advisory could be matched for. */
async function scanInventory({ platform, version, apps, updates }, out) {
  // loaded here: the build gate that others download (scripts/buildAction.js) scans no server
  const inventory = require("./inventory");
  const windows = require("./windows");
  if (windows.productOf({ platform, version })) {
    const { result, guide } = await windows.scanWindows({ platform, version, updates: updates ?? [] }, cache("msrc"));
    return { merged: result, engines: { microsoft: { name: "Microsoft Security Update Guide", version: guide.id } }, errors: {}, syft: null, unmatched: ["programs installed on Windows, .NET Framework among them"] };
  }
  const distro = inventory.distroOf({ platform, version });
  if (!distro) throw Object.assign(new Error(`${platform || "This system"} ${version || ""}`.trim() + " isn't one FactStone matches advisories for yet."), { code: "SERVER_UNSUPPORTED" });
  // one arm64 package says what the server is ("all" and "noarch" say nothing)
  const arch = apps.some((a) => /^(arm64|aarch64)$/.test(a.Architecture)) ? "arm64" : "amd64";
  const { packages, unmatched } = inventory.packagesOf(apps, inventory.needsIndex(distro, apps) ? await inventory.sourcesOf(distro, arch, cache("sources")) : null);
  if (!packages.length) throw Object.assign(new Error("The inventory lists no package of this distribution."), { code: "NO_INVENTORY" });
  // where the daily match looks for it
  await fs.promises.writeFile(path.join(out, "syft.json"), JSON.stringify(inventory.bom(distro, packages)));
  return { ...(await rematch(out)), unmatched };
}

// a system Grype knows nothing of would look clean: it is said instead
const unknownTo = (syft) => {
  const id = syft?.distro?.id;
  return id && !KNOWN_SYSTEMS.has(id) && syft.artifacts.some((a) => ["deb", "rpm", "apk", "alpm"].includes(a.type)) ? `it has no advisories for ${syft.distro.prettyName || id}, so its system packages weren't checked` : null;
};
async function read(out, errors, ran) {
  const answer = async (engine, name) => (errors[engine] || !ran[engine] ? null : json(path.join(out, name)));
  const syft = await answer("syft", "syft.json");
  const got = { grype: errors.syft ? null : await answer("grype", "grype.json"), gitleaks: await answer("gitleaks", "gitleaks.json") };
  if (!syft && !got.grype && !got.gitleaks && Object.keys(errors).length) throw Object.assign(new Error(Object.entries(errors).map(([e, m]) => `${e}: ${m}`).join("; ").slice(0, 900)), { code: "SCAN_FAILED" });
  const unknown = got.grype && unknownTo(syft);
  return { ...got, syft: syft && Buffer.from(JSON.stringify(syft)), errors: unknown ? { ...errors, grype: unknown } : errors };
}

module.exports = { ENGINES, stop, update, databases, scan, infra, scanFiles, scanInventory, unzip, rematch, home };
