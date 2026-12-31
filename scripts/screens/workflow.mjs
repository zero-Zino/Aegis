// From a log file to a report, as a person would do it.

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { wait } from "./app.mjs";

export async function workflow(app, folder, sample, clean) {
  const { check, click, count, dialog, get, has, key, picture, replace, text, until, write } = app;
  const file = (name) => path.join(folder, name);
  const before = fs.readFileSync(sample);
  const focused = () => get("document.activeElement.id");
  const selected = () => text(".finding[aria-selected=true] .title");
  const state = () => text(".finding .state");
  const told = (words) => until(`document.querySelector("#notice").textContent.includes(${JSON.stringify(words)})`);
  const listed = () => until(`!!document.querySelector(".finding")`);

  await app.size(1240, 800);
  await app.theme("dark");
  await replace("#reviewer", "Sam");
  await picture("start");

  // Scan
  check("a scan needs a log", await get(`document.querySelector("#scan").disabled`));
  await click("#add");
  await dialog("cancel");
  check("a cancelled dialog changes nothing", !(await has(".logs li")));
  await click("#add");
  await dialog(sample);
  await until(`!!document.querySelector(".logs li")`);
  await replace("#title", "Office <b>PC</b>");
  await click("#scan");
  await listed();
  check("12 findings", (await count(".finding")) === 12);
  check("the case name is text, not HTML", (await text(".name h1")) === "Office <b>PC</b>");

  // Find
  const first = await selected();
  await get("document.activeElement.blur()");
  await key("ArrowDown");
  check("arrow down", (await selected()) !== first);
  await key("ArrowUp");
  check("arrow up", (await selected()) === first);
  await key("f", true);
  check("Ctrl+F goes to the search box", (await focused()) === "search");
  await write("203.0.113.45");
  const found = await count(".finding");
  check("search", found > 0 && found < 12, found);
  await app.choose("#search", "nothing like this");
  check("no match is explained", (await text(".empty")) === "No finding matches these filters.");
  await app.choose("#search", "");
  await app.choose("#severity", "high");
  check("severity filter", (await count(".finding")) === 7);
  await app.choose("#severity", "informational");
  await click("#density");
  check("compact rows", (await get(`document.querySelector(".finding").offsetHeight`)) === 32);
  await click("#density");

  // Decide, with the keyboard only
  await get(`document.querySelector("#list").focus()`);
  await key("Enter");
  check("Enter goes to the decision", (await focused()).startsWith("decision-"));
  await key(" ");
  await get(`document.querySelector("#note").focus()`);
  await write("not our address, called the user");
  check("fast typing keeps every letter", (await get(`document.querySelector("#note").value`)) === "not our address, called the user");
  check("a draft is marked", (await state()) === "Not recorded yet");
  await key("Enter", true);
  await wait(200);
  check("Ctrl+Enter records", (await state()) === "Suspicious");
  check("who and when", (await text(".recorded")).startsWith("Recorded by Sam"));
  await key("Enter", true);
  await picture("findings");
  await click("#next");
  check("next unreviewed", (await selected()) !== first);
  check("a new finding starts without a note", (await get(`document.querySelector("#note").value`)) === "");
  await click("#note");
  await write("half a thought");

  // Other tabs
  await click("#tab-history");
  check("recording twice adds one entry", (await count(".entry")) === 2);
  await click("#tab-timeline");
  await click(".timeline li:last-child button");
  check("the timeline opens a finding", (await selected()).includes("Security log cleared"));
  await click("#tab-coverage");
  await wait(150);
  check("coverage lists the file", (await text(".page")).includes("SHA-256"));

  // Report
  await click("#tab-report");
  await replace("#client", "Example & Co");
  for (const kind of ["html", "csv", "json"]) {
    await click(`#${kind}`);
    await dialog(file(`report.${kind}`));
    await told("Report saved");
    check(`${kind} report`, fs.statSync(file(`report.${kind}`)).size > 500);
    await click("#dismiss");
  }
  const html = fs.readFileSync(file("report.html"), "utf8");
  check("the report is complete and safe", html.includes("Example &amp; Co") && html.includes("not our address") && !html.includes("<b>PC</b>"));

  // Save, close, reopen
  await click("#close");
  check("asks before losing work", await has("#question[open]"));
  check("the question has the focus", (await focused()).startsWith("answer-"));
  await picture("question");
  await key("Escape");
  check("Escape goes back", !(await has("#question[open]")) && (await has("#close")));
  await key("s", true);
  await dialog(file("saved.json"));
  await told("Saved");
  await click("#close");
  await click("#answer-discard");
  await key("o", true);
  await dialog(file("saved.json"));
  await listed();
  check("the decision is in the saved case", (await state()) === "Suspicious");
  await click("#close");

  // Problems
  fs.writeFileSync(file("changed.json"), fs.readFileSync(file("saved.json"), "utf8").replace('"high"', '"low"'));
  await click("#open");
  await dialog(file("changed.json"));
  await until(`!!document.querySelector(".alert:not([hidden])")`);
  check("a changed case is read-only", !(await has("#record")));
  await click("#close");
  fs.writeFileSync(file("broken.json"), "nonsense");
  await click("#open");
  await dialog(file("broken.json"));
  await told("not a valid Aegis case");
  await click("#dismiss");

  // Nothing found
  await click("#remove-0").catch(() => {});
  await click("#add");
  await dialog(clean);
  await until(`document.querySelectorAll(".logs li").length === 1`);
  await click("#scan");
  await until(`!!document.querySelector(".nothing")`);
  check("no findings does not mean safe", (await text(".nothing")).includes("does not prove that the computer is safe"));
  await picture("nothing-found");
  await click("#close");
  await click("#answer-discard");

  await click("#rules");
  check("18 rules", (await count(".cards li")) === 18);
  await click("#back");
  check("the log was not changed", before.equals(fs.readFileSync(sample)));

  execFile("powershell", ["-NoProfile", "-Command", `[void](Get-Process -Id ${app.pid}).CloseMainWindow()`]);
  for (let i = 0; i < 60 && app.exitCode() === null; i++) await wait(100);
  check("the window closes", app.exitCode() === 0, app.exitCode());
}
