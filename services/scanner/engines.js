"use strict";

// FactStone's own image scanners, each run in its own container from an image pinned by digest (a tag
// can be moved to other code, as happened to Trivy in March 2026; a digest can't).
// A scan runs with no network, no capabilities, a read-only root and as an unprivileged user: an image
// under scan is someone else's files, and is only ever read, never run.
// shortcut: the engines run through Docker on the worker's host; ship them as binaries in the worker's own image when production has no Docker socket
const { spawn, spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const ENGINES = {
  trivy: { name: "Trivy", version: "0.76.2", image: "ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb" },
  syft: { name: "Syft", version: "1.57.2", image: "ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a" },
  grype: { name: "Grype", version: "0.122.1", image: "ghcr.io/anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c" },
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
const TRIVY = (out, write) => [...mount(cache("trivy"), "/cache", !write), ...mount(out, "/out"), ENGINES.trivy.image, "--cache-dir", "/cache"];
const MEMORY = ["--cache-backend", "memory"];
const GRYPE_ENV = ["-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", "-e", "GRYPE_DB_CACHE_DIR=/cache"];
const OFFLINE = ["--skip-db-update", "--skip-java-db-update", "--offline-scan"];
const json = async (file) => {
  if ((await fs.promises.stat(file)).size > MAX_ANSWER) throw Object.assign(new Error("the scanner's answer is too large to read"), { code: "SCAN_FAILED" });
  return JSON.parse(await fs.promises.readFile(file, "utf8"));
};

/** Downloads today's advisory databases (Trivy's, with its Java index, and Grype's). → databases() */
const folders = () => Promise.all(["trivy", "grype"].map((e) => fs.promises.mkdir(cache(e), { recursive: true })));
// java: Trivy's index of jars is a gigabyte, and only an image with jars needs it
async function update({ java = true } = {}) {
  await folders();
  const out = await fs.promises.mkdtemp(path.join(os.tmpdir(), "fs-scan-db-"));
  try {
    const trivy = async () => {
      await run([...box({ network: true }), ...TRIVY(out, true), "image", "--download-db-only", "--quiet"], UPDATE_MS);
      if (java) await run([...box({ network: true }), ...TRIVY(out, true), "image", "--download-java-db-only", "--quiet"], UPDATE_MS);
    };
    await Promise.all([trivy(), run([...box({ network: true }), ...GRYPE_ENV, ...mount(cache("grype"), "/cache"), ENGINES.grype.image, "db", "update", "-q"], UPDATE_MS)]);
  } finally {
    await fs.promises.rm(out, { recursive: true, force: true });
  }
  return databases();
}

/** { trivy: { version, updatedAt }, grype: { built, from } }, each null until it was downloaded. Read from the engines themselves. */
async function databases() {
  // made here: Docker would make a missing one as root, and no download could be written to it
  await folders();
  const trivy = await run([...box({}), ...mount(cache("trivy"), "/cache", true), ENGINES.trivy.image, "--cache-dir", "/cache", "version", "--format", "json"], 60000).then((said) => JSON.parse(said.slice(said.indexOf("{"))).VulnerabilityDB, () => null);
  const grype = await run([...box({}), ...GRYPE_ENV, "-e", "GRYPE_DB_AUTO_UPDATE=false", ...mount(cache("grype"), "/cache", true), ENGINES.grype.image, "db", "status", "-o", "json"], 60000).then((said) => JSON.parse(said.slice(said.indexOf("{"))), () => null);
  return {
    trivy: trivy?.UpdatedAt ? { version: trivy.Version, updatedAt: trivy.UpdatedAt } : null,
    grype: grype?.built ? { built: grype.built, from: String(grype.from ?? "").split("?")[0] || null, schema: grype.schemaVersion ?? null } : null,
  };
}

const grypeOn = (out) => [...box({}), ...GRYPE_ENV, "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_DB_VALIDATE_AGE=false", ...mount(cache("grype"), "/cache", true), ...mount(out, "/out"), ENGINES.grype.image, "sbom:/out/syft.json", "-o", "json", "--file", "/out/grype.json", "-q"];

/**
 * scan(dir, out): dir is an OCI layout (read-only to the engines), out an empty folder for their answers.
 * → { trivy, grype, sbom (CycloneDX, Trivy's), syft (Syft's own package list), errors: { engine: message } }.
 * One engine failing leaves the other's answer; both failing throws.
 */
// need: what is looked for; what isn't doesn't run (a build whose policies are off). say: hears what runs now
async function scan(dir, out, files = false, need = { vulns: true, secrets: true, licenses: true, packages: true }, say = async () => {}) {
  // before any mount: Docker makes a missing folder as root, and a download after this scan couldn't write beside it
  await folders();
  const errors = {};
  const tried = (engine, work) => work.catch((err) => void (errors[engine] = err.message));
  const look = [need.vulns && "vuln", need.secrets && "secret", need.licenses && "license"].filter(Boolean);
  if (look.length) await say(`Trivy looks for ${[need.vulns && "vulnerabilities", need.secrets && "secrets", need.licenses && "licenses"].filter(Boolean).join(", ")}`);
  if (look.length) await tried("trivy", (async () => {
    await run([...box({}), ...mount(dir, "/in", true), ...TRIVY(out), ...(files ? ["fs"] : ["image"]), ...OFFLINE, ...MEMORY, "--quiet", ...(files ? [] : ["--input", "/in"]), "--format", "json", "--list-all-pkgs", "--scanners", look.join(","), "--timeout", "14m", "-o", "/out/trivy.json", ...(files ? ["/in"] : [])], SCAN_MS);
    await run([...box({}), ...TRIVY(out), "convert", "--quiet", "--format", "cyclonedx", "-o", "/out/sbom.cdx.json", "/out/trivy.json"], 120000).catch(() => {}); // no package list for the daily match then; the scan itself stands
  })());
  if (need.vulns || need.packages) await say(`Syft lists the installed packages${need.vulns ? ", and Grype checks each one against its own advisories" : ""}`);
  if (need.vulns || need.packages) await tried("grype", (async () => {
    await run([...box({}), "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", ...mount(dir, "/in", true), ...mount(out, "/out"), ENGINES.syft.image, "scan", files ? "dir:/in" : "oci-dir:/in", "-o", "syft-json=/out/syft.json", "-q"], SCAN_MS);
    if (need.vulns) await run(grypeOn(out), SCAN_MS);
  })());
  return read(out, errors, { trivy: look.length > 0, grype: need.vulns });
}

/** A folder of files (a Lambda function's code, unzipped) → the same answer as scan(): Trivy reads the folder, Syft lists it for Grype. */
// shortcut: Trivy's fs mode reads lock files (requirements.txt, package-lock.json) but not installed packages (a dist-info folder),
// which Syft and Grype do read: those findings have one engine's word. Add a Trivy rootfs pass and merge both when two opinions matter there.
const scanFiles = (dir, out) => scan(dir, out, true);

/** A zip's files written under dir (it exists and is empty), inside a container with no network: the archive is someone else's, and is never opened on the host. */
async function unzip(zip, dir) {
  await run([...box({}), ...mount(zip, "/in.zip", true), ...mount(dir, "/files"), "--entrypoint", "unzip", ENGINES.trivy.image, "-q", "-o", "/in.zip", "-d", "/files"], 2 * 60 * 1000);
}

/** The same image's stored package lists matched against today's databases, without the image. out holds sbom.cdx.json and syft.json. */
async function rematch(out) {
  const errors = {};
  const tried = (engine, work) => work.catch((err) => void (errors[engine] = err.message));
  // an engine that gave no package list at scan time has nothing to match again
  for (const [engine, list] of [["trivy", "sbom.cdx.json"], ["grype", "syft.json"]]) if (!fs.existsSync(path.join(out, list))) errors[engine] = "no package list was kept from the scan";
  if (!errors.trivy) await tried("trivy", run([...box({}), ...TRIVY(out), "sbom", ...MEMORY, "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--quiet", "--format", "json", "--list-all-pkgs", "-o", "/out/trivy.json", "/out/sbom.cdx.json"], SCAN_MS));
  if (!errors.grype) await tried("grype", run(grypeOn(out), SCAN_MS));
  return read(out, errors);
}

/** A server's software, as its inventory lists it ({ platform, version, apps }), matched by both engines → the same answer as scan(), and unmatched: names no advisory could be matched for. */
async function scanInventory({ platform, version, apps, updates }, out) {
  // loaded here: the build gate that others download (scripts/buildAction.js) scans no server
  const inventory = require("./inventory");
  const windows = require("./windows");
  if (windows.productOf({ platform, version })) {
    const { result, guide } = await windows.scanWindows({ platform, version, updates: updates ?? [] }, cache("msrc"));
    return { merged: result, engines: { microsoft: { name: "Microsoft Security Update Guide", version: guide.id } }, errors: {}, sbom: null, syft: null, unmatched: ["programs installed on Windows, .NET Framework among them"] };
  }
  const distro = inventory.distroOf({ platform, version });
  if (!distro) throw Object.assign(new Error(`${platform || "This system"} ${version || ""}`.trim() + " isn't one FactStone matches advisories for yet."), { code: "SERVER_UNSUPPORTED" });
  // one arm64 package says what the server is ("all" and "noarch" say nothing)
  const arch = apps.some((a) => /^(arm64|aarch64)$/.test(a.Architecture)) ? "arm64" : "amd64";
  const { packages, unmatched } = inventory.packagesOf(apps, inventory.needsIndex(distro, apps) ? await inventory.sourcesOf(distro, arch, cache("sources")) : null, distro.sourceless);
  if (!packages.length) throw Object.assign(new Error("The inventory lists no package of this distribution."), { code: "NO_INVENTORY" });
  // where the daily match looks for each engine's own list
  await fs.promises.writeFile(path.join(out, "sbom.cdx.json"), JSON.stringify(inventory.bom("trivy", distro, packages)));
  await fs.promises.writeFile(path.join(out, "syft.json"), JSON.stringify(inventory.bom("grype", distro, packages)));
  return { ...(await rematch(out)), unmatched };
}

async function read(out, errors, ran = { trivy: true, grype: true }) {
  const at = (name) => path.join(out, name);
  const got = { trivy: errors.trivy || !ran.trivy ? null : await json(at("trivy.json")), grype: errors.grype || !ran.grype ? null : await json(at("grype.json")) };
  if (!got.trivy && !got.grype && Object.keys(errors).length) throw Object.assign(new Error(Object.entries(errors).map(([e, m]) => `${e}: ${m}`).join("; ").slice(0, 900)), { code: "SCAN_FAILED" });
  const file = (name) => fs.promises.readFile(at(name)).catch(() => null);
  return { ...got, sbom: await file("sbom.cdx.json"), syft: await file("syft.json"), errors };
}

module.exports = { ENGINES, stop, update, databases, scan, scanFiles, scanInventory, unzip, rematch, home };
