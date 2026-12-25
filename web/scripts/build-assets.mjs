#!/usr/bin/env node
// 确定性构建 web 资源：Tailwind CSS 4 + esbuild 0.28.2 → internal/ui/static/generated。
// 输出：内容哈希 JS/CSS/chunk、确定性 manifest.json、第三方许可声明汇总。
// 失败时不覆盖已有目标目录；临时文件只放仓库 .tmp/。
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import esbuild from "esbuild";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(scriptDir, "..");
const repoRoot = path.resolve(webDir, "..");
const tmpRoot = path.join(repoRoot, ".tmp");

// 封闭清单：仅允许以下 JS 岛按需分块。terminal（xterm 6.0.0）因严格 CSP
// 准入未满足而刻意不在此列（见 docs/zh-CN/specs/web-ui-conventions.md §5.4）。
const ALLOWED_ISLANDS = ["chart", "yaml-editor", "upload"];
const REQUIRED_ISLANDS = ["chart", "yaml-editor", "upload"];
const NOTICES_FILE = "THIRD_PARTY_NOTICES.txt";
const MANIFEST_FILE = "manifest.json";

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function integrityOf(data) {
  return "sha256-" + createHash("sha256").update(data).digest("base64");
}

function sortObject(value) {
  if (Array.isArray(value)) return value.map(sortObject);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = sortObject(value[key]);
    return out;
  }
  return value;
}

function parseArgs(argv) {
  const args = { outdir: null, verify: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--verify") {
      args.verify = true;
    } else if (arg === "--outdir") {
      const value = argv[++i];
      if (!value) throw new Error("--outdir 缺少路径");
      args.outdir = path.resolve(repoRoot, value);
    } else if (arg.startsWith("--outdir=")) {
      args.outdir = path.resolve(repoRoot, arg.slice("--outdir=".length));
    } else {
      throw new Error(`未知参数: ${arg}`);
    }
  }
  if (args.verify && args.outdir) throw new Error("--verify 与 --outdir 不能同时使用");
  return args;
}

function readPackageIdentity(packageDir) {
  const pkgPath = path.join(packageDir, "package.json");
  if (!fs.existsSync(pkgPath)) return null;
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  if (!pkg.name) return null;
  return { name: pkg.name, version: pkg.version || "", license: pkg.license || "" };
}

function collectNotices(metafile) {
  const packages = new Map();
  for (const input of Object.keys(metafile.inputs)) {
    const absolute = path.resolve(webDir, input);
    if (!absolute.split(path.sep).includes("node_modules")) continue;
    let dir = path.dirname(absolute);
    while (dir.startsWith(webDir) && dir !== webDir) {
      if (path.basename(dir) === "node_modules") break;
      const identity = readPackageIdentity(dir);
      if (identity) {
        const realDir = fs.realpathSync(dir);
        packages.set(`${identity.name}@${identity.version}`, { ...identity, dir: realDir });
        break;
      }
      dir = path.dirname(dir);
    }
  }
  // Tailwind 生成 CSS（preflight/theme utilities），声明同样随产物保留。
  for (const name of ["tailwindcss", "@tailwindcss/cli"]) {
    const dir = path.join(webDir, "node_modules", ...name.split("/"));
    const identity = readPackageIdentity(dir);
    if (identity) {
      packages.set(`${identity.name}@${identity.version}`, { ...identity, dir: fs.realpathSync(dir) });
    }
  }
  const entries = [...packages.values()].sort((a, b) =>
    a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name),
  );
  const sections = [];
  for (const pkg of entries) {
    let licenseText = "";
    for (const candidate of fs.readdirSync(pkg.dir).sort()) {
      if (/^(licen[cs]e|licence|copying)(\.(md|txt))?$/i.test(candidate)) {
        const full = path.join(pkg.dir, candidate);
        if (fs.statSync(full).isFile()) {
          licenseText = fs.readFileSync(full, "utf8").trim();
          break;
        }
      }
    }
    if (!licenseText) {
      licenseText = pkg.license ? `License: ${pkg.license}` : "License text unavailable in package.";
    }
    sections.push(
      `================================================================================\n` +
        `${pkg.name} ${pkg.version} (${pkg.license || "see text"})\n` +
        `================================================================================\n` +
        `${licenseText}\n`,
    );
  }
  const header =
    "Third-party notices for web assets embedded in the Containix binary.\n" +
    "Generated deterministically from bundled packages; do not edit by hand.\n\n";
  return header + sections.join("\n");
}

function runTailwind(stageDir) {
  const bin = path.join(webDir, "node_modules", ".bin", "tailwindcss");
  if (!fs.existsSync(bin)) throw new Error("缺少 tailwindcss 可执行文件；请先 pnpm -C web install --frozen-lockfile");
  const tmpCss = path.join(stageDir, ".app.css");
  const result = spawnSync(bin, ["-i", "src/input.css", "-o", tmpCss, "--minify"], {
    cwd: webDir,
    encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1" },
  });
  if (result.error) throw new Error(`tailwindcss 启动失败: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`tailwindcss 构建失败 (exit ${result.status}): ${(result.stderr || result.stdout || "").trim()}`);
  }
  const css = fs.readFileSync(tmpCss);
  fs.rmSync(tmpCss, { force: true });
  if (css.length === 0) throw new Error("tailwindcss 输出为空");
  const cssName = `app-${sha256Hex(css).slice(0, 12)}.css`;
  fs.writeFileSync(path.join(stageDir, cssName), css);
  return cssName;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function acquirePublishLock(lockPath) {
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      const fd = fs.openSync(lockPath, "wx");
      fs.writeFileSync(fd, `${process.pid} ${Date.now()}\n`);
      return fd;
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > 120_000) {
          fs.rmSync(lockPath, { force: true });
          continue;
        }
      } catch {
        // 锁文件在检查时被释放，直接重试。
      }
      if (Date.now() > deadline) throw new Error("publish lock 等待超时");
      await sleep(25);
    }
  }
}

function releasePublishLock(fd, lockPath) {
  try {
    fs.closeSync(fd);
  } catch {
    // ignore
  }
  try {
    fs.rmSync(lockPath, { force: true });
  } catch {
    // ignore
  }
}

// 同文件系统暂存 + 加锁备份/回滚发布：旧目录先改名为备份，新目录就位后删除备份；
// 任一步失败恢复旧目录，保证旧 manifest 与资产字节不被破坏。
async function publishStage(stageDir, outDir) {
  const parentDir = path.dirname(outDir);
  const base = path.basename(outDir);
  fs.mkdirSync(parentDir, { recursive: true });
  // mkdtemp 默认 0700；发布前显式设为可读目录/文件权限。
  fs.chmodSync(stageDir, 0o755);
  for (const entry of fs.readdirSync(stageDir)) {
    const full = path.join(stageDir, entry);
    if (fs.statSync(full).isFile()) fs.chmodSync(full, 0o644);
  }
  const lockPath = path.join(parentDir, `.${base}.publish.lock`);
  const lockFd = await acquirePublishLock(lockPath);
  const backupDir = path.join(parentDir, `.${base}.backup-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  let movedOld = false;
  let published = false;
  try {
    if (fs.existsSync(outDir)) {
      fs.renameSync(outDir, backupDir);
      movedOld = true;
    }
    if (process.env.CONTAINIX_ASSETS_TEST_FAIL_PUBLISH === "1") {
      throw new Error("injected publish failure");
    }
    try {
      fs.renameSync(stageDir, outDir);
      published = true;
    } catch (err) {
      if (movedOld && !fs.existsSync(outDir)) {
        try {
          fs.renameSync(backupDir, outDir);
          movedOld = false;
        } catch (restoreErr) {
          throw new Error(`publish failed: ${err.message}; rollback failed: ${restoreErr.message}`);
        }
      }
      throw err;
    }
    if (movedOld) {
      try {
        fs.rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // 新目录已就位；清理备份失败不破坏本次发布。
      }
      movedOld = false;
    }
  } finally {
    if (!published && movedOld && fs.existsSync(backupDir)) {
      try {
        if (!fs.existsSync(outDir)) fs.renameSync(backupDir, outDir);
      } catch {
        // 恢复失败保留备份供人工/下次发布处理；错误仍由上层抛出。
      }
    }
    releasePublishLock(lockFd, lockPath);
  }
}

async function buildOnce(outDir) {
  fs.mkdirSync(tmpRoot, { recursive: true });
  const stageDir = fs.mkdtempSync(path.join(tmpRoot, "assets-build-"));
  try {
    const cssFile = runTailwind(stageDir);

    let result;
    try {
      result = await esbuild.build({
        absWorkingDir: webDir,
        entryPoints: { app: path.join(webDir, "src", "app.ts") },
        outdir: stageDir,
        bundle: true,
        splitting: true,
        format: "esm",
        target: "es2022",
        platform: "browser",
        minify: true,
        sourcemap: false,
        legalComments: "eof",
        entryNames: "[name]-[hash]",
        chunkNames: "chunk-[hash]",
        assetNames: "[name]-[hash]",
        metafile: true,
        write: true,
        logLevel: "silent",
      });
    } catch (err) {
      const messages = Array.isArray(err.errors)
        ? err.errors.map((e) => `${e.location?.file || ""}:${e.location?.line || 0} ${e.text}`).join("; ")
        : String(err.message || err);
      throw new Error(`esbuild 构建失败: ${messages}`);
    }

    const outputs = result.metafile.outputs;
    const appEntry = path.join(webDir, "src", "app.ts");
    let appFile = "";
    const islandFiles = new Map();
    const emittedFiles = new Set();

    for (const [outPath, meta] of Object.entries(outputs)) {
      const resolvedOut = path.resolve(webDir, outPath);
      if (!resolvedOut.startsWith(stageDir + path.sep)) continue;
      const name = path.basename(resolvedOut);
      if (name.endsWith(".map")) throw new Error(`禁止产出 source map: ${name}`);
      emittedFiles.add(name);
      if (!meta.entryPoint) continue;
      const entry = path.resolve(webDir, meta.entryPoint);
      if (entry === appEntry) {
        appFile = name;
        continue;
      }
      const rel = path.relative(path.join(webDir, "src", "islands"), entry);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(`未在封闭清单中的入口点: ${meta.entryPoint}`);
      }
      const islandName = rel.replace(/\.(ts|tsx|js|mjs)$/, "");
      if (!ALLOWED_ISLANDS.includes(islandName)) {
        throw new Error(`岛 "${islandName}" 不在封闭清单中；新增岛须先更新规格/ADR`);
      }
      if (!/\.(js)$/.test(name)) throw new Error(`岛 ${islandName} 未产生 JS 分块: ${name}`);
      islandFiles.set(islandName, name);
    }
    if (!appFile) throw new Error("esbuild 未产出入口 app-*.js");
    for (const island of REQUIRED_ISLANDS) {
      if (!islandFiles.has(island)) throw new Error(`缺少岛分块: ${island}`);
    }

    const files = {};
    const allAssetNames = [cssFile, appFile, ...emittedFiles].filter((v, i, a) => a.indexOf(v) === i);
    for (const name of allAssetNames.sort()) {
      if (!/\.(js|css)$/.test(name)) throw new Error(`非预期产物文件: ${name}`);
      const data = fs.readFileSync(path.join(stageDir, name));
      files[name] = { sha256: sha256Hex(data), integrity: integrityOf(data) };
    }

    const manifest = {
      version: 1,
      "app.js": `/static/generated/${appFile}`,
      "app.css": `/static/generated/${cssFile}`,
      entry: { js: appFile, css: cssFile },
      islands: Object.fromEntries([...islandFiles.entries()].sort(([a], [b]) => a.localeCompare(b))),
      files: sortObject(files),
    };
    fs.writeFileSync(path.join(stageDir, MANIFEST_FILE), JSON.stringify(sortObject(manifest), null, 2) + "\n");
    fs.writeFileSync(path.join(stageDir, NOTICES_FILE), collectNotices(result.metafile));

    // 校验产物目录只包含预期文件（无残留 source map/临时文件）。
    const allowed = new Set([...allAssetNames, MANIFEST_FILE, NOTICES_FILE]);
    for (const actual of fs.readdirSync(stageDir)) {
      if (!allowed.has(actual)) throw new Error(`产物目录存在非预期文件: ${actual}`);
    }

    await publishStage(stageDir, outDir);
    return manifest;
  } catch (err) {
    fs.rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}

function listFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full).map((p) => path.join(entry.name, p)));
    else out.push(entry.name);
  }
  return out.sort();
}

async function verifyDeterminism() {
  fs.mkdirSync(tmpRoot, { recursive: true });
  const base = fs.mkdtempSync(path.join(tmpRoot, "assets-verify-"));
  try {
    const a = path.join(base, "a");
    const b = path.join(base, "b");
    const manifestA = await buildOnce(a);
    const manifestB = await buildOnce(b);
    const filesA = listFiles(a);
    const filesB = listFiles(b);
    if (JSON.stringify(filesA) !== JSON.stringify(filesB)) {
      throw new Error(`构建文件集合不一致: ${filesA} vs ${filesB}`);
    }
    for (const name of filesA) {
      const da = fs.readFileSync(path.join(a, name));
      const db = fs.readFileSync(path.join(b, name));
      if (!da.equals(db)) throw new Error(`重复构建字节不一致: ${name}`);
    }
    if (JSON.stringify(manifestA) !== JSON.stringify(manifestB)) throw new Error("manifest 不一致");
    process.stdout.write(`assets:verify 通过（${filesA.length} 个文件，入口 ${manifestA.entry.js} / ${manifestA.entry.css}）\n`);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.verify) {
    await verifyDeterminism();
    return;
  }
  const outDir = args.outdir || path.join(repoRoot, "internal", "ui", "static", "generated");
  const manifest = await buildOnce(outDir);
  process.stdout.write(`assets: ${manifest.entry.js} ${manifest.entry.css} → ${path.relative(repoRoot, outDir)}\n`);
}

main().catch((err) => {
  process.stderr.write(`build-assets: ${err.message || err}\n`);
  process.exit(1);
});
