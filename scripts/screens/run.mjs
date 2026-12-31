// Tests Studio's screens in the real program, with real Windows file dialogs.
// Needs Node 22 or newer and a signed-in desktop. Nothing has to be installed.
//
//   cargo build --release
//   node scripts/screens/run.mjs [folder for pictures]

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withStudio } from "./app.mjs";
import { layout } from "./layout.mjs";
import { workflow } from "./workflow.mjs";

const built = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../target/release");
const pictures = process.argv[2] && path.resolve(process.argv[2]);
const folder = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-screens-"));
if (pictures) fs.mkdirSync(pictures, { recursive: true });

execFileSync(path.join(built, "aegis.exe"), ["demo", path.join(folder, "logs")]);
const sample = path.join(folder, "logs", "compromised-office-pc.jsonl");
const clean = path.join(folder, "logs", "clean-office-pc.jsonl");
const hostile = path.join(folder, "hostile.jsonl");
fs.writeFileSync(hostile, fs.readFileSync(sample, "utf8").replaceAll("frontdesk", "<script>window.hit=1</script><img src=x onerror=window.hit=1>"));

const studio = path.join(built, "aegis-studio.exe");
const out = pictures ?? folder;
const failures = await Promise.all([
  withStudio("workflow", studio, out, [], (app) => workflow(app, folder, sample, clean)),
  withStudio("layout", studio, out, [hostile], layout),
]);
fs.rmSync(folder, { recursive: true, force: true });
const total = failures[0] + failures[1];
console.log(total ? `${total} checks failed` : "All checks passed");
process.exit(total ? 1 : 0);
