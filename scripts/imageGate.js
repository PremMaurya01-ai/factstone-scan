#!/usr/bin/env node
"use strict";
// A build's gate: scans a local image, or a repository's files, with FactStone's own engines (Grype, Syft and Gitleaks, the same
// as the worker's, and Checkov for the repository's infrastructure files) and ends the build when it must not ship. Run it after `docker build`, before `docker push`:
//   node scripts/imageGate.js my-app:latest [--fail-on critical|high|none]
//   node scripts/imageGate.js --path .        (a repository that builds no image)
// It is also the GitHub Action others use (action/action.yml): scripts/buildAction.js gathers this file and the few it needs,
// so it may require nothing but Node itself and those. The databases are downloaded when this machine has none.
// Exit 0: may ship. 1: blocked (each reason printed). 2: the scan itself couldn't run, or FactStone couldn't be asked.
// With FACTSTONE_URL and either FACTSTONE_TOKEN (the account's workflow token) or, on GitHub, the job's permission id-token: write
// (GitHub itself then says which repository this is, and no token is stored; FACTSTONE_ACCOUNT names the account when a workspace has several), the scan is sent to FactStone, which judges
// it against the account's own container policies, keeps the run for the Pipelines tab and alerts on a block.
// With none of these the rules are fixed here: any secret, and a vulnerability with a fix at or above --fail-on. With only some of
// them the build stops and says what is missing: a scan nobody at FactStone hears of must not look like one that passed there.
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const engines = require("../services/scanner/engines");
const { merge } = require("../services/scanner/merge");
const { describe } = require("../connector/provider/aws/imageDetail");

const LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

/** What stops the build → [{ rule, what, where }]. Pure. */
function reasons({ secrets = [], settings = [], findings = [] }, failOn = "HIGH") {
  const floor = LEVELS.indexOf(failOn);
  return [
    ...settings.map((s) => ({ rule: "SECRET_IN_SETTINGS", what: `${s.name} holds a secret`, where: s.from === "ENV" ? "an ENV line of the image" : s.from === "LABEL" ? "a label of the image" : "the build's history (an ARG or a RUN line)" })),
    ...secrets.map((s) => ({ rule: "SECRET_IN_FILE", what: s.title || s.rule, where: `${s.file}${s.line ? `, line ${s.line}` : ""}` })),
    ...(floor < 0 ? [] : findings.filter((f) => f.fixed && LEVELS.indexOf(f.severity) >= floor).map((f) => ({ rule: "VULNERABILITY_WITH_A_FIX", what: `${f.id} (${f.severity}) in ${f.package} ${f.installed}`, where: `fixed in ${f.fixed}` }))),
  ];
}

const POLICY = { kev: "Known exploited vulnerabilities", critfix: "Severe vulnerabilities", secrets: "Secrets", root: "Runs as root", eol: "System past its support", license: "Denied licenses", health: "No health check", ports: "Remote access ports", buildfile: "Dockerfile habits", infra: "Dangerous infrastructure settings" };
// names and paths come from someone's repository: one line, so none can start a command of the CI system's own
const line = (v) => String(v ?? "").replace(/[\p{Cc}\u2028\u2029]+/gu, " ");
const cell = (v) => line(v).slice(0, 300).replace(/[&<>|`\\[\]*_~]/g, (c) => `&#${c.charCodeAt(0)};`);

/** The run's page in GitHub: the verdict, and each policy that failed with what it found. fails: FactStone's, or the fixed rules' own. Pure. */
function summary({ target, result, counts, fails, judge, on = [], off = [], unreached = [] }) {
  const names = (list) => list.map((p) => cell(POLICY[p] ?? p)).join(", ");
  const passed = on.filter((p) => !fails.some((f) => (f.name ?? f.policy) === p));
  const said = { pass: "Passed", warn: "Passed, with audit findings", block: "Blocked" }[result];
  return [
    `## FactStone: ${said}`, "", `${cell(target)}: ${counts}. ${judge}`, "",
    ...(fails.length ? ["| Policy | Effect | Found | For example |", "| --- | --- | --- | --- |", ...fails.map((f) => `| ${cell(POLICY[f.policy] ?? f.name ?? f.policy)} | ${f.block ? "Block" : "Audit"} | ${f.count} | ${f.items.slice(0, 5).map(cell).join("<br>")} |`), ""] : []),
    ...(passed.length ? [`Checked and passed: ${names(passed)}.`, ""] : []),
    ...(unreached.length ? [`Not reached, the build was stopped before them: ${names(unreached)}.`, ""] : []),
    ...(off.length ? [`Turned off in FactStone, so not checked: ${names(off)}.`, ""] : []),
  ].join("\n");
}

/** Where the scan is sent. Plain http would show the token to anyone on the way: only this machine's own address may use it. */
function addressOf(url) {
  const u = new URL(url);
  if (u.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) throw new Error("FACTSTONE_URL must be https: the token would be sent in the open.");
  return u.href.replace(/\/+$/, "");
}

const FRESH_MS = 3 * 60 * 1000;
/**
 * How this build signs in to FactStone → a function that gives the token, or null: it can't. A stored token, or a pass GitHub
 * signs for this repository and this one account, or for this FactStone, which knows whose the repository is; that is good for minutes and a scan takes longer, so a new one is asked for in between.
 */
function signInOf({ token, account, url }, env = process.env, clock = Date.now) {
  if (token) return async () => token;
  const [from, by] = [env.ACTIONS_ID_TOKEN_REQUEST_URL, env.ACTIONS_ID_TOKEN_REQUEST_TOKEN];
  if (!(account || url) || !from || !by) return null;
  const audience = `factstone:${account || new URL(url).origin}`;
  let held = null;
  return async () => {
    if (held && clock() - held.at < FRESH_MS) return held.token;
    const answer = await fetch(`${from}&audience=${encodeURIComponent(audience)}`, { headers: { authorization: `Bearer ${by}` }, signal: AbortSignal.timeout(15000) });
    const pass = answer.ok && (await answer.json()).value;
    if (!pass) throw new Error(`GitHub gave this build no pass (${answer.status})`);
    console.log(`::add-mask::${line(pass)}`);
    held = { token: pass, at: clock() };
    return pass;
  };
}

// what started this build, as GitHub wrote it on the build machine; {}: another CI system, or a person's machine
function eventOf(env) {
  try {
    return JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  } catch {
    return {};
  }
}
/**
 * Why FactStone can't be asked → null: it can. { why, stop }: stop is false when nothing is wrong with the workflow file (nobody
 * asked for FactStone, or GitHub gives this pull request neither secrets nor a pass): the built-in rules then judge. Pure but for the event's file.
 */
function unasked({ url, token, account, signIn }, env = process.env) {
  if (url && signIn) return null;
  if (!url && !token && !account) return { stop: false, why: "not connected to FactStone" };
  const pr = eventOf(env).pull_request;
  const fork = Boolean(pr) && pr.head?.repo?.full_name !== pr.base?.repo?.full_name;
  if (fork || env.GITHUB_ACTOR === "dependabot[bot]") return { stop: false, why: `GitHub gives a pull request ${fork ? "from a fork" : "of Dependabot's"} no secrets and no pass, so FactStone wasn't asked` };
  if (!url) return { stop: true, why: `the FactStone step has ${token ? "a token" : "an account"} but no url: add url, your FactStone's address, under with:` };
  return { stop: true, why: env.GITHUB_ACTIONS ? "GitHub gives this job no pass to sign in to FactStone with: add permissions: contents: read and id-token: write to the job. If this repository's GitHub account isn't connected to FactStone, give token instead (its secret may be empty)" : "only GitHub can say who a build is: give token, the workflow token from Containers > Workflows in FactStone" };
}

/** What was asked, from the command line or from a GitHub Action's inputs → { image, path, failOn } or null. */
function asked(argv, env = process.env) {
  const given = (name) => (env[`INPUT_${name}`] ?? "").trim();
  const after = (flag) => (argv.includes(flag) ? (argv[argv.indexOf(flag) + 1] ?? "") : undefined);
  const failOn = (after("--fail-on") ?? (given("FAIL-ON") || "high")).toUpperCase();
  const dir = after("--path") ?? given("PATH");
  const image = (argv[0] && !argv[0].startsWith("--") ? argv[0] : "") || given("IMAGE");
  // the action with neither scans the repository it runs in
  const path = image ? "" : dir || (env.GITHUB_ACTIONS && !argv.length ? "." : "");
  if (![...LEVELS, "NONE"].includes(failOn) || (!image && !path) || image.startsWith("-")) return null;
  return { image, path, failOn };
}

/** The workflow file that runs this build, as it is here → { path, text } or undefined. A value typed beside a secret's name is left out. */
// shortcut: the first 20,000 characters; a change after them isn't noticed
function workflowFile(env) {
  const at = String(env.GITHUB_WORKFLOW_REF ?? "").split("@")[0];
  const file = at.startsWith(`${env.GITHUB_REPOSITORY}/`) ? at.slice(env.GITHUB_REPOSITORY.length + 1) : "";
  if (!file || file.length > 250) return undefined;
  try {
    const text = fs.readFileSync(path.join(env.GITHUB_WORKSPACE, file), "utf8").replace(/\0/g, "").replace(/^(\s*(?:- )?[\w-]*(?:token|password|secret|key)[\w-]*\s*[:=]\s*)(?!["']?\$\{\{)\S.*$/gim, "$1(hidden)").slice(0, 20000);
    return text.trim() ? { path: file, text } : undefined;
  } catch {
    return undefined; // the repository isn't checked out here
  }
}

/** Which build this is, from the CI system's own variables (GitHub Actions, GitLab), or from git on a person's machine. */
function build(env = process.env) {
  const git = (...args) => {
    try {
      return execFileSync("git", args, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    } catch {
      return "";
    }
  };
  const event = eventOf(env);
  const said = event.pull_request?.title || event.head_commit?.message || env.CI_COMMIT_MESSAGE || git("log", "-1", "--format=%s");
  const more = { message: line(String(said).split("\n")[0]).trim().slice(0, 300), by: env.GITHUB_ACTOR || env.GITLAB_USER_LOGIN, event: env.GITHUB_EVENT_NAME || env.CI_PIPELINE_SOURCE, number: Number(env.GITHUB_RUN_NUMBER || env.CI_PIPELINE_IID) || undefined };
  // GitHub builds a pull request as if merged: its own last commit is the one people know
  const p = event.pull_request;
  const pr = p?.number && p.base?.ref ? { number: p.number, into: String(p.base.ref).slice(0, 300), ...(/^https:\/\//.test(p.html_url ?? "") && { url: p.html_url }), ...(p.user?.login && { author: String(p.user.login).slice(0, 100) }) } : undefined;
  const workflow = workflowFile(env);
  const url = env.GITHUB_RUN_ID ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : env.CI_JOB_URL;
  return {
    repo: env.GITHUB_REPOSITORY || env.CI_PROJECT_PATH || path.basename(git("rev-parse", "--show-toplevel")) || "local",
    ref: env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || env.CI_COMMIT_REF_NAME || git("rev-parse", "--abbrev-ref", "HEAD") || "local",
    title: env.GITHUB_WORKFLOW || env.CI_JOB_NAME || "Run by hand",
    commit: p?.head?.sha || env.GITHUB_SHA || env.CI_COMMIT_SHA || git("rev-parse", "HEAD") || "none",
    ...(url && { url }),
    ...(pr && { pr }),
    ...(workflow && { workflow }),
    ...Object.fromEntries(Object.entries(more).filter(([, v]) => v)),
  };
}

/** The scan sent to FactStone and its verdict → { result, fails }. The image stays here: only what was found is sent. */
async function report({ target, kind, run, need, got, result, settings, user, config, made, stopped, infra, seen }, { url, signIn }, env = process.env) {
  const cut = (v, n) => String(v ?? "").slice(0, n);
  const body = {
    ...build(env),
    image: cut(target, 600),
    kind,
    ...(run && { run }),
    ...(config && { config }),
    engines: { gitleaks: result.secrets !== null ? engines.ENGINES.gitleaks.version : null, grype: got.grype ? engines.ENGINES.grype.version : null, ...(infra?.found && { checkov: engines.ENGINES.checkov.version }), ...(seen && { syft: got.syft ? engines.ENGINES.syft.version : null, seen }), errors: Object.fromEntries(Object.entries(got.errors).map(([e, m]) => [e, cut(m, 600)])) },
    scan: {
      ...(stopped && { stopped }),
      // what was really looked at: an engine that failed didn't look
      looked: { vulns: need.vulns && Boolean(got.grype) && !got.errors.grype, secrets: need.secrets && result.secrets !== null, licenses: need.licenses && Boolean(got.syft), packages: need.packages && Boolean(got.syft), ...(infra && { infra: Boolean(infra.found) }) },
      ...(infra?.found && { infra: { found: infra.found.slice(0, 2000).map((f) => ({ ...f, file: cut(f.file, 600), resource: cut(f.resource, 300) || null, skipped: cut(f.skipped, 300) || null })), unread: infra.unread.slice(0, 50).map((f) => cut(f, 600)), passed: infra.passed } }),
      ...(need.packages && got.syft && installed(JSON.parse(got.syft), result.os)),
      ...(!(need.packages && got.syft) && { os: result.os }),
      user: cut(user, 200) || null,
      ...(made && { made: { ...made, ports: made.ports.slice(0, 200).map((p) => cut(p, 20)) } }),
      findings: result.findings.map((f) => ({ id: cut(f.id, 80), aliases: (f.aliases ?? []).slice(0, 20), severity: f.severity, package: cut(f.package, 300), installed: cut(f.installed, 200), fixed: cut(f.fixed, 200), ...(seen && { cvss: f.cvss ?? null, epss: f.epss?.score ?? null }) })),
      secrets: (result.secrets ?? []).map((s) => ({ title: cut(s.title || s.rule, 160), file: cut(s.file, 600), line: s.line ?? null })),
      settings: (need.secrets ? settings : []).map((s) => ({ name: cut(s.name, 100), from: s.from })),
      licenses: [...new Set((result.packages ?? []).flatMap((p) => p.licenses))].map((l) => cut(l, 200)).slice(0, 5000),
    },
  };
  const answer = await fetch(`${url}/api/v1/pipeline/runs`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${await signIn()}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(60000) });
  const said = await answer.json().catch(() => null);
  // no verdict is not a pass: the build stops until FactStone answers
  if (!answer.ok || !said?.data?.result) throw new Error(`FactStone didn't judge the scan (${answer.status}${said?.message ? `: ${said.message}` : ""})`);
  return said.data;
}

/** Syft's package list as the policies ask about it → { packages, os }. Pure. */
function installed(syft, os) {
  const packages = [...new Set((syft.artifacts ?? []).map((a) => `${a.name}@${a.version}`.slice(0, 300)))].slice(0, 20000);
  return { packages, os: os ?? (syft.distro?.id ? { family: String(syft.distro.id).slice(0, 60), version: syft.distro.versionID ? String(syft.distro.versionID).slice(0, 60) : null, endOfLife: false } : null) };
}

/** Tells FactStone something about the run beside its verdict. Only for the page: a failure never stops the build, but for a build it doesn't know: no verdict will come. → the answer's data or null */
async function tellRun({ url, signIn }, at, body) {
  try {
    const answer = await fetch(`${url}/api/v1/pipeline/runs/${at}`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${await signIn()}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    const said = await answer.json().catch(() => null);
    if (answer.status === 401) throw Object.assign(new Error(`FactStone doesn't take this build (401${said?.message ? `: ${said.message}` : ""})`), { refused: true });
    return answer.ok ? (said?.data ?? null) : null;
  } catch (err) {
    if (err.refused && at === "start") throw err;
    return null;
  }
}

/** The run begun in FactStone, which says what to look for. Asked three times: a server that restarts for a moment would leave out what only it asks for. → tellRun's answer */
async function startRun(to, body, wait = 4000) {
  for (let tries = 3; ; tries--) {
    const begun = await tellRun(to, "start", body);
    if (begun || tries === 1) return begun;
    await new Promise((done) => setTimeout(done, wait));
  }
}

const day = (at) => (at ? String(at).slice(0, 10) : "an unknown day");
// today's advisory database: a build machine usually starts with none
async function download(say) {
  await say("Getting today's vulnerability advisories");
  const now = await engines.update().catch(async (err) => {
    const held = await engines.databases();
    if (!held.grype) throw err;
    await say(`The newest advisories couldn't be downloaded, those held are used: ${line(err.message).slice(0, 200)}`);
    return held;
  });
  await say(`Advisories ready: Grype's of ${day(now.grype?.built)}`);
  return now.grype?.built ?? null;
}
// what isn't needed doesn't run: with no policy about vulnerabilities, no advisory is downloaded either
async function scan(dir, out, files, need, now, say) {
  let advisories = null;
  if (need.vulns) {
    await now("DATABASES");
    advisories = await download(say);
  }
  await now("SCAN");
  return { ...(await engines.scan(dir, out, files, need, say)), advisories };
}

/** The repository's infrastructure files held to the checks FactStone asked for → { found, unread, passed }, or { error }: why nobody looked. */
async function infraOf(files, out, checks) {
  // names from outside go to a command line
  const ids = checks.filter((id) => /^CKV2?_[A-Z0-9]+_\d+$/.test(id));
  try {
    if (!fs.readdirSync(files).length) return { error: "the repository isn't checked out on this machine: add actions/checkout before this step" };
    fs.mkdirSync(out);
    return await engines.infra(fs.realpathSync(files), out, ids);
  } catch (err) {
    return { error: err.message };
  }
}

/** A local image written out as the engines read it, and its own settings → { layout, settings, user } */
function open(image, dir) {
  const layout = path.join(dir, "image");
  const tar = path.join(dir, "image.tar");
  fs.mkdirSync(layout);
  execFileSync("docker", ["save", "-o", tar, image], { stdio: ["ignore", "ignore", "inherit"] });
  execFileSync("tar", ["-xf", tar, "-C", layout]);
  // a build machine has little room, and a large image is here twice
  fs.rmSync(tar);
  return { layout, ...settingsOf(layout, image) };
}
/** The image in an OCI layout → { settings, user }: its ENV lines, labels and build history. Leaves the layout naming that one image. */
function settingsOf(layout, image) {
  const at = (digest) => path.join(layout, "blobs", ...digest.split(":"));
  const blob = (digest) => JSON.parse(fs.readFileSync(at(digest)));
  let [entry] = JSON.parse(fs.readFileSync(path.join(layout, "index.json"))).manifests;
  let manifest = blob(entry.digest);
  // an image with a list of platforms: the one that is here, and not a build's attestation. The engines are shown that one alone (Syft can't read the list)
  if (manifest.manifests) {
    entry = manifest.manifests.find((m) => m.platform?.os !== "unknown" && fs.existsSync(at(m.digest)));
    if (!entry) throw new Error(`${image} has no platform on this machine`);
    fs.writeFileSync(path.join(layout, "index.json"), JSON.stringify({ schemaVersion: 2, manifests: [entry] }));
    manifest = blob(entry.digest);
  }
  const { secrets: settings, user, healthcheck, ports, add, update } = describe(blob(manifest.config.digest), manifest);
  const layers = manifest.layers ?? [];
  return { settings, user, size: { layers: layers.length, bytes: layers.reduce((n, l) => n + (l.size ?? 0), 0) }, config: manifest.config.digest, made: { healthcheck, ports, add, update } };
}

async function main(argv, env = process.env) {
  const want = asked(argv, env);
  if (!want) {
    console.error("Usage: node scripts/imageGate.js <image> | --path <folder> [--fail-on critical|high|medium|low|none]");
    return 2;
  }
  const { image, failOn } = want;
  const url = (env.INPUT_URL || env.FACTSTONE_URL || "").trim();
  const token = (env.INPUT_TOKEN || env.FACTSTONE_TOKEN || "").trim();
  if (token && env.GITHUB_ACTIONS) console.log(`::add-mask::${line(token)}`);
  const account = (env.INPUT_ACCOUNT || env.FACTSTONE_ACCOUNT || "").trim();
  const signIn = signInOf({ token, account, url }, env);
  // told before the scan, not after minutes of it
  const alone = unasked({ url, token, account, signIn }, env);
  if (alone?.stop) throw new Error(alone.why);
  const to = url && signIn ? { url: addressOf(url), signIn } : null;
  const target = image || (want.path === "." ? "repository files" : `repository files in ${want.path}`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fs-gate-"));
  const kind = image ? "IMAGE" : "FILES";
  const begun = to && (await startRun(to, { ...build(env), image: target.slice(0, 600), kind }));
  const run = begun?.id;
  // each line goes to the build's own log and, as it happens, to the build's page in FactStone
  const say = async (...texts) => {
    const lines = texts.map((t) => line(t).slice(0, 400));
    for (const l of lines) console.log(`  ${l}`);
    for (let n = 0; run && n < lines.length; n += 60) await tellRun(to, `${run}/step`, { log: lines.slice(n, n + 60) });
  };
  // a build that is cancelled (GitHub sends SIGINT, others SIGTERM) says so, instead of looking as if it still ran
  let over = false;
  const cancelled = async () => {
    over = true;
    engines.stop();
    fs.rmSync(dir, { recursive: true, force: true });
    if (run) await tellRun(to, `${run}/failed`, { cancelled: true });
    process.exit(130);
  };
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, cancelled);
  const tell = (file, text) => env[file] && fs.appendFileSync(env[file], `${text}\n`);
  try {
    if (begun?.skip) {
      console.log(`FactStone gate: ${line(target)}\n  NOT SCANNED: this branch isn't one of those chosen for this repository in FactStone (Containers > Workflows).`);
      tell("GITHUB_OUTPUT", "result=skipped");
      return 0;
    }
    const out = path.join(dir, "out");
    fs.mkdirSync(out);
    console.log(`FactStone gate: ${line(target)}`);
    await say(image ? `Reading ${target} on the build machine` : `Reading the ${target}`);
    const step = async (name) => run && tellRun(to, `${run}/step`, { step: name });
    const none = { vulns: false, secrets: false, licenses: false, packages: false };
    const refused = Boolean(begun?.stops?.workflow);
    const { layout, settings, user, config, made, size } = refused ? { settings: [], user: null } : image ? open(image, dir) : { layout: fs.realpathSync(want.path), settings: [], user: null };
    if (to && !begun) console.log("  FactStone didn't answer as the scan began, so it isn't shown live and the infrastructure files aren't looked at");
    if (size) await say(`Image read: ${size.layers} layers, ${(size.bytes / 1e6).toFixed(1)} MB, runs as ${user || "root"}`);
    // FactStone's policies say what to look for; not told: everything but the package list
    let need = refused ? none : (begun?.need ?? { vulns: true, secrets: true, licenses: true, packages: false });
    let stopped = refused ? "WORKFLOW" : undefined;
    if (refused) await say("This workflow file was refused in FactStone: the image isn't scanned");
    // secrets first: they need no advisories, so a build they block ends in seconds and not after minutes of download
    let held = null;
    let got = { grype: null, syft: null, gitleaks: null, errors: {} };
    if (need.secrets) {
      await step("SECRETS");
      const apart = path.join(dir, "secrets");
      fs.mkdirSync(apart);
      got = await engines.scan(layout, apart, !image, { ...none, secrets: true }, say);
      held = merge(got).secrets ?? [];
      const n = held.length + settings.length;
      await say(n ? `Secrets found: ${n}` : "No secrets found");
      // with no FactStone to ask, any secret stops the build
      if (n && (to ? begun?.stops?.secrets : true)) {
        stopped = "SECRETS";
        need = { ...none, secrets: true };
        await say("Secrets stop this build, so the rest isn't looked at: take them out and build again");
      }
    }
    if (!stopped && (need.vulns || need.licenses || need.packages)) {
      got = await scan(layout, out, !image, { ...need, secrets: false }, step, say);
    }
    // asked for by a FactStone that knows of it: an older one sends no list, and takes no answer
    let infra = null;
    if (!stopped && begun?.infra?.length) {
      await step("INFRA");
      await say("Checkov reads the infrastructure files: Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles and workflows");
      infra = await infraOf(image ? env.GITHUB_WORKSPACE || env.CI_PROJECT_DIR || process.cwd() : layout, path.join(dir, "infra"), begun.infra);
      if (infra.found) await say(infra.found.length ? `Dangerous infrastructure settings found: ${infra.found.length}` : `No dangerous infrastructure setting found; checks passed: ${infra.passed}`, ...(infra.unread.length ? [`Not written in a way Checkov can read, so not checked: ${infra.unread.slice(0, 10).join(", ")}${infra.unread.length > 10 ? ` and ${infra.unread.length - 10} more` : ""}`] : []));
    }
    if (infra?.error) got.errors = { ...got.errors, checkov: infra.error };
    const result = { ...merge(got), secrets: held };
    const secrets = held ?? [];
    // what the engines had before them, for the build's page: a count of nothing found means little without it
    const seen = Array.isArray(begun?.infra) ? { ...(size && { layers: size.layers, bytes: size.bytes }), ...(got.syft && { packages: result.packages.length }), ...(got.grype && got.advisories && { advisories: got.advisories }) } : null;
    // not looked for is said so: it isn't none found
    const counts = [need.vulns ? `${result.findings.length} vulnerabilities` : "vulnerabilities not looked for", need.secrets ? `${secrets.length} secrets in files${image ? `, ${settings.length} in settings` : ""}` : "secrets not looked for"].join(", ");
    await say(`Scanned by ${[held && "Gitleaks", got.syft && "Syft", got.grype && "Grype", infra?.found && "Checkov"].filter(Boolean).join(", ") || "no engine: no policy that is on needs one"}; ${counts}`, ...Object.entries(got.errors).map(([engine, why]) => `${engine} gives no answer: ${line(why).slice(0, 200)}`));
    let verdict;
    let judge;
    if (to) {
      verdict = await report({ target, kind, run, need, got, result, settings, user, config, made, stopped, infra, seen }, to, env);
      judge = "Judged by FactStone against this account's policies.";
      await say(`Judged by FactStone against this account's policies (run ${verdict.id})`);
      if (verdict.on?.length) await say(`Policies on, so checked: ${line(verdict.on.map((p) => POLICY[p] ?? p).join(", "))}`);
      if (verdict.unreached?.length) await say(`Not reached, the build was stopped before them: ${line(verdict.unreached.map((p) => POLICY[p] ?? p).join(", "))}`);
      if (verdict.off?.length) await say(`Turned off in FactStone, so not checked: ${line(verdict.off.map((p) => POLICY[p] ?? p).join(", "))}`);
    } else {
      const stop = reasons({ secrets, settings, findings: result.findings }, failOn);
      const by = (policy, test) => ({ policy, block: true, items: stop.filter((r) => test(r.rule)).map((r) => `${r.what} (${r.where})`) });
      const fails = [by("secrets", (r) => r !== "VULNERABILITY_WITH_A_FIX"), by("critfix", (r) => r === "VULNERABILITY_WITH_A_FIX")].filter((f) => f.items.length).map((f) => ({ ...f, count: f.items.length }));
      verdict = { result: fails.length ? "block" : "pass", fails };
      judge = `Judged by the built-in rules: any secret, and a vulnerability with a fix at ${failOn} or above.`;
      // said, so nobody takes this for the account's own verdict
      console.log(`  ${alone.why}; ${judge[0].toLowerCase()}${judge.slice(1)}`);
    }
    const told = verdict.fails.flatMap((f) => [
      `${f.block ? "BLOCK" : "AUDIT"} ${POLICY[f.policy] ?? line(f.name ?? f.policy)}: ${f.count} found`,
      ...f.items.slice(0, 10).map((item) => `- ${line(item)}`),
      ...(f.count > 10 ? [`... and ${f.count - 10} more${to ? ", on the Workflows tab" : ""}`] : []),
    ]);
    const blocked = verdict.result === "block";
    tell("GITHUB_STEP_SUMMARY", summary({ target, result: verdict.result, counts, fails: verdict.fails, judge, on: verdict.on, off: verdict.off, unreached: verdict.unreached }));
    tell("GITHUB_OUTPUT", `result=${verdict.result}`);
    if (verdict.id) tell("GITHUB_OUTPUT", `run-id=${line(verdict.id)}`);
    await say(...told, blocked ? "BLOCKED: it must not ship." : verdict.result === "warn" ? "PASSED, with audit findings: nothing that blocks." : "PASSED.");
    if (blocked && env.GITHUB_ACTIONS) console.log(`::error title=FactStone blocked this build::${verdict.fails.filter((f) => f.block).map((f) => `${POLICY[f.policy] ?? line(f.name ?? f.policy)}: ${f.count}`).join(", ").replace(/%/g, "%25")}`);
    return blocked ? 1 : 0;
  } catch (err) {
    // the engines were stopped by cancelled(), which tells FactStone and ends the process
    if (over) return new Promise(() => {});
    if (run) await tellRun(to, `${run}/step`, { log: [`Stopped without a verdict: ${line(err.message).slice(0, 300)}`] });
    if (run) await tellRun(to, `${run}/failed`, {});
    throw err;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { reasons, build, startRun, signInOf, unasked, infraOf, summary, addressOf, asked, settingsOf, installed };
if (require.main === module)
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`FactStone gate: no verdict, so the build stops: ${line(err.message)}`);
      if (process.env.GITHUB_ACTIONS) console.log(`::error title=FactStone gave no verdict, so the build stops::${line(err.message).replace(/%/g, "%25")}`);
      process.exit(2);
    }
  );
