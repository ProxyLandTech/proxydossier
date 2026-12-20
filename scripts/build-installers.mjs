// Build only the installer for the current native Rust target. Nothing is published.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, copyFileSync, mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import os from "node:os";

const repo = fileURLToPath(new URL("../", import.meta.url));
const gui = path.join(repo, "crates", "proxydossier-gui");
// Native dependencies may embed their build directory. Use a neutral CARGO_TARGET_DIR for Windows distributions.
const targetDir = process.env.CARGO_TARGET_DIR ? path.resolve(repo, process.env.CARGO_TARGET_DIR) : path.join(repo, "target");
const env = { ...process.env, CARGO_TARGET_DIR: targetDir };
// Remap machine-specific compiler paths in distributable binaries.
const rustflags = env.CARGO_ENCODED_RUSTFLAGS
  ? env.CARGO_ENCODED_RUSTFLAGS.split("\u001f")
  : (env.RUSTFLAGS ?? "").split(/\s+/).filter(Boolean);
if (process.platform === "win32") rustflags.push("-C", "link-arg=/IGNORE:4099");
for (const [from, to] of [[os.homedir(), "/build/user"], [repo, "/build/proxydossier"]]) {
  for (const prefix of new Set([from, from.replaceAll("\\", "/"), from.replaceAll("/", "\\")])) {
    rustflags.push("--remap-path-prefix", prefix + "=" + to);
  }
}
env.CARGO_ENCODED_RUSTFLAGS = rustflags.join("\u001f");
if (process.platform === "win32") {
  const key = Object.keys(env).find(k => k.toLowerCase() === "path") ?? "Path";
  const clean = (env[key] ?? "").split(";").filter(p => !/WinLibs|mingw/i.test(p)).join(";");
  for (const k of Object.keys(env)) if (k.toLowerCase() === "path") delete env[k];
  env[key] = clean;
}

function run(executable, args, cwd = repo, capture = false) {
  const result = spawnSync(executable, args, { cwd, env, encoding: "utf8", stdio: capture ? "pipe" : "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${executable} exited with ${result.status}`);
  return capture ? result.stdout.trim() : "";
}

const target = run("rustc", ["--print", "host-tuple"], repo, true);
const formats = {
  "x86_64-pc-windows-msvc": ["nsis", ".exe"],
  "x86_64-unknown-linux-gnu": ["appimage", ".AppImage"],
  "x86_64-apple-darwin": ["dmg", ".dmg"],
  "aarch64-apple-darwin": ["dmg", ".dmg"],
};
const format = formats[target];
if (!format || (process.argv[2] && process.argv[2] !== target)) throw new Error(`Unsupported or unexpected native Rust target: ${target}`);
const [bundle, extension] = format;
const exe = process.platform === "win32" ? ".exe" : "";
const configFile = path.join(gui, "src-tauri", "installer.conf.json");
const config = { bundle: { targets: [bundle], externalBin: ["binaries/pd"], createUpdaterArtifacts: false } };
if (process.platform === "win32") config.bundle.windows = { webviewInstallMode: { type: "offlineInstaller", silent: true }, nsis: { installMode: "currentUser" } };
if (process.platform === "darwin") config.bundle.macOS = { signingIdentity: "-" };

run("cargo", ["build", "--release", "--locked", "-p", "proxydossier-cli"]);
const pd = path.join(targetDir, "release", `pd${exe}`);
const sidecar = path.join(gui, "src-tauri", "binaries");
mkdirSync(sidecar, { recursive: true });
copyFileSync(pd, path.join(sidecar, `pd-${target}${exe}`));
writeFileSync(configFile, JSON.stringify(config, null, 2));

const started = Date.now();
const args = [path.join(gui, "node_modules", "@tauri-apps", "cli", "tauri.js"), "build", "--ci", "--bundles", bundle, "--config", configFile];
if (process.platform === "win32") args.push("--no-sign");
args.push("--", "--locked");
run(process.execPath, args, gui);

const bundleDir = path.join(targetDir, "release", "bundle", bundle);
const installers = readdirSync(bundleDir).filter(name => name.endsWith(extension) && statSync(path.join(bundleDir, name)).mtimeMs >= started - 2000);
if (installers.length !== 1) throw new Error(`Expected exactly one freshly built ${bundle} installer; found ${installers.length}`);
const output = path.join(targetDir, "installers", target);
mkdirSync(output, { recursive: true });
const installer = installers[0];
copyFileSync(path.join(bundleDir, installer), path.join(output, installer));
copyFileSync(pd, path.join(output, `pd-${target}${exe}`));
copyFileSync(path.join(repo, "INSTALL.md"), path.join(output, "INSTALL.md"));
for (const name of [installer, `pd-${target}${exe}`]) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path.join(output, name))) hash.update(chunk);
  writeFileSync(path.join(output, `${name}.sha256`), `${hash.digest("hex")}  ${name}\n`);
}
console.log(`Installer and SHA-256 checksums: ${output}`);
