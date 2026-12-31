// Starts the real program and controls its window through the browser component's
// debugging port. The port exists only for this test: Studio never opens one.

import { spawn, execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const KEYS = { Enter: 13, Tab: 9, Escape: 27, ArrowDown: 40, ArrowUp: 38, " ": 32 };

/** Runs `test` against a new Studio window and returns the number of failures. */
export async function withStudio(name, program, folder, files, test) {
  let failures = 0;
  const check = (what, ok, detail) => {
    if (!ok) failures += 1;
    console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${what}${ok || detail === undefined ? "" : ` ${JSON.stringify(detail)}`}`);
  };
  const port = 9300 + Math.floor(Math.random() * 600);
  const profile = path.join(folder, `profile-${port}`);
  const studio = spawn(program, files, {
    env: {
      ...process.env,
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
      WEBVIEW2_USER_DATA_FOLDER: profile,
    },
  });
  let exitCode = null;
  studio.on("exit", (code) => { exitCode = code; });
  const errors = [];
  try {
    const send = await connect(port, errors);
    const app = controls(send, studio, folder);
    await app.until(`!!document.querySelector("#app")?.className`);
    await test({ ...app, check, exitCode: () => exitCode });
  } catch (error) {
    check(error.stack, false);
  }
  check("no script errors", errors.length === 0, errors);
  if (exitCode === null) studio.kill();
  await wait(300);
  fs.rmSync(profile, { recursive: true, force: true, maxRetries: 8, retryDelay: 200 });
  return failures;
}

async function connect(port, errors) {
  let page;
  for (let i = 0; i < 300 && !page; i++) {
    await wait(50);
    const pages = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).catch(() => []);
    page = pages.find((p) => p.type === "page");
  }
  if (!page) throw new Error("The window did not open.");
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((done) => { socket.onopen = done; });
  const waiting = new Map();
  let last = 0;
  socket.onmessage = ({ data }) => {
    const { id, result, error, method, params } = JSON.parse(data);
    if (id) waiting.get(id)?.(result ?? error);
    else if (method === "Runtime.exceptionThrown") errors.push(params.exceptionDetails.exception?.description);
    else if (method === "Runtime.consoleAPICalled" && params.type === "error") errors.push(params.args.map((a) => a.description ?? a.value));
    else if (method === "Log.entryAdded" && params.entry.level === "error") errors.push(params.entry.text);
  };
  const send = (method, params = {}) => new Promise((done, failed) => {
    const id = ++last;
    const limit = setTimeout(() => failed(new Error(`Studio did not answer ${method}`)), 15000);
    waiting.set(id, (answer) => { clearTimeout(limit); waiting.delete(id); done(answer); });
    socket.send(JSON.stringify({ id, method, params }));
  });
  for (const domain of ["Runtime", "Log", "Page"]) await send(`${domain}.enable`);
  return send;
}

function controls(send, studio, folder) {
  /** Runs an expression in the page. */
  const get = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  const until = async (expression, limit = 20000) => {
    for (const end = Date.now() + limit; !(await get(expression)); await wait(30)) {
      if (Date.now() > end) throw new Error(`Waited too long for ${expression}`);
    }
  };
  const click = async (selector) => {
    const at = await get(`(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      if (!e) return null;
      e.scrollIntoView({ block: "nearest" });
      const r = e.getBoundingClientRect();
      return [r.x + r.width / 2, r.y + r.height / 2];
    })()`);
    if (!at) throw new Error(`Nothing matches ${selector}`);
    for (const type of ["mousePressed", "mouseReleased"]) {
      await send("Input.dispatchMouseEvent", { type, x: at[0], y: at[1], button: "left", clickCount: 1 });
    }
    await wait(120);
  };
  const key = async (name, ctrl = false) => {
    const text = !ctrl && { Enter: "\r", " ": " " }[name];
    const event = { key: name, windowsVirtualKeyCode: KEYS[name] ?? name.toUpperCase().charCodeAt(0), modifiers: ctrl ? 2 : 0 };
    await send("Input.dispatchKeyEvent", { type: text ? "keyDown" : "rawKeyDown", ...(text && { text }), ...event });
    await send("Input.dispatchKeyEvent", { type: "keyUp", ...event });
    await wait(120);
  };
  const write = async (text) => {
    for (const character of text) await send("Input.dispatchKeyEvent", { type: "char", text: character });
    await wait(120);
  };
  return {
    get, until, click, key, write, pid: studio.pid,
    text: (selector) => get(`document.querySelector(${JSON.stringify(selector)})?.textContent ?? ""`),
    has: (selector) => get(`!!document.querySelector(${JSON.stringify(selector)})`),
    count: (selector) => get(`document.querySelectorAll(${JSON.stringify(selector)}).length`),
    /** Replaces the text of a field, as a person would. */
    replace: async (selector, text) => { await click(selector); await key("a", true); await write(text); },
    choose: async (selector, value) => {
      await get(`(() => { const e = document.querySelector("${selector}"); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event(e.tagName === "SELECT" ? "change" : "input")); })()`);
      await wait(200);
    },
    size: async (width, height, scale = 1) => {
      await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
      await wait(120);
    },
    theme: async (value) => {
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });
      await wait(200);
    },
    picture: async (name) => {
      await wait(350);
      const { data } = await send("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(folder, `${name}.png`), Buffer.from(data, "base64"));
    },
    /** Answers the Windows file dialog with a path, or "cancel". */
    dialog: (file) => new Promise((done, failed) => {
      execFile("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path.join(here, "dialog.ps1"), "-ProcessId", String(studio.pid), "-Path", file],
        (error, output) => (output.trim().endsWith("closed") ? done() : failed(new Error(`File dialog: ${output} ${error ?? ""}`))));
    }),
  };
}
