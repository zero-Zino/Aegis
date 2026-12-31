// The frame around an open case, and its simpler tabs.

import { ask, button, count, field, fill, h } from "./core.js";
import { ghost, sticker } from "./art.js";
import { Findings } from "./review.js";

const TABS = [["findings", "Findings"], ["timeline", "Timeline"], ["coverage", "Coverage"], ["history", "History"], ["report", "Report"]];
const PAGE = 200;

export async function showCase(app, view) {
  const { case: open } = view;
  if (app.screen !== "case") {
    app.screen = "case";
    app.root.className = "case";
    app.findings = new Findings();
    app.stickers = h("ul.stickers", { "aria-label": "Findings by severity" });
    app.words = h(".words");
    app.lid = h("aside.lid", { "aria-label": "Summary" }, h("p.wordmark", {}, "aegis"), app.stickers, h(".say", {}, ghost(), app.words));
    app.tabs = h("nav", { "aria-label": "Case" });
    app.title = h(".name");
    app.alert = h(".alert", { role: "alert" });
    app.page = h(".page-area");
    app.root.replaceChildren(app.lid, h(".work", {},
      h("header", {}, app.tabs, app.title), app.alert, h("main.terminal", {}, app.page)));
  }
  fill(app.stickers, open.severities, () => stickers(open));
  fill(app.words, [open.severities, open.active, open.reviewed, open.unchecked, open.complete], () => summary(open));
  fill(app.tabs, open.tab, () => TABS.map(([id, label]) =>
    button(label, { "show-tab": id }, { id: `tab-${id}`, "aria-current": open.tab === id ? "page" : null })));
  fill(app.title, [open.title, open.changed], () => [
    h("h1", { title: open.title }, open.title || "Untitled case"),
    h("p.saved", {}, open.changed ? "Not saved" : "Saved"),
    button("Save", "save", { kind: "primary", id: "save", disabled: !open.changed, title: "Ctrl+S" }),
    button("Save as\u2026", "save-as", { id: "save-as" }),
    button("Close case", "close-case", { id: "close" })]);
  app.alert.hidden = !open.problem;
  app.alert.textContent = open.problem ? `This case was changed outside Aegis: ${open.problem}. Do not rely on it.` : "";

  if (open.tab === "findings") {
    if (app.page.firstChild !== app.findings.root) app.page.replaceChildren(app.findings.root);
    app.page.shown = null;
    await app.findings.show(view);
  } else if (open.tab === "report") {
    report(app, view);
  } else {
    const load = { timeline: () => listing("timeline", timeline), coverage: async () => coverage(await ask("coverage")), history: () => listing("history", (items) => items.map(entry), [
      h("h2", {}, "Case history"),
      h("p", {}, "Each entry includes a fingerprint of the one before it, which reveals casual or accidental edits. It is not a digital signature."),
      !open.problem && h("p", {}, "No outside changes found.")]) }[open.tab];
    if (app.page.shown === JSON.stringify(open.tab)) return;
    const content = await load();
    fill(app.page, open.tab, () => h(".page", { tabindex: "0", "aria-label": open.tab }, content));
  }
}

const stickers = (open) => open.severities
  .filter((s) => s.count > 0 || s.value !== "informational")
  .map((s) => h("li", { class: s.count ? s.value : `${s.value} none` },
    sticker(s.value), h("strong", {}, s.count.toLocaleString("en")), h("span", {}, s.label.toLowerCase())));

// What the ghost says: a short readout of the case.
function summary(open) {
  const { active, reviewed, unchecked, complete } = open;
  const worst = open.severities.find((s) => s.count > 0);
  const done = active ? Math.floor((10 * reviewed) / active) : 0;
  return [
    h("p.result", {}, h("strong", {}, `${count(active, "finding")}.`), " ",
      worst ? `Start with the most serious: ${worst.count} ${worst.label.toLowerCase()}.` : "That does not prove that the computer is safe."),
    unchecked > 0 && h("p.gap", {}, `${count(unchecked, "log type")} could not be checked: no such events.`),
    !complete && h("p.gap", {}, "Part of the logs could not be read or listed."),
    unchecked === 0 && complete && h("p", {}, "Every type of log the rules need was present."),
    active > 0 && h("p.reviewed", {}, `${reviewed} of ${active} reviewed`,
      h("span.bar", { "aria-hidden": "true" }, h("b", {}, "#".repeat(done)), ".".repeat(10 - done))),
    (unchecked > 0 || !complete) && button("See coverage", { "show-tab": "coverage" }, { id: "see-coverage" }),
  ];
}

// A long list that grows on request.
async function listing(command, build, before = []) {
  const holder = h(".listing");
  const more = button("", () => add(), { id: "more" });
  let shown = 0;
  async function add() {
    const page = await ask(command, { start: shown });
    if (!page) return;
    shown += page.items.length;
    holder.append(...build(page.items, shown === page.items.length));
    more.hidden = shown >= page.total;
    more.textContent = `Show ${Math.min(PAGE, page.total - shown)} more of ${page.total.toLocaleString("en")}`;
    if (!page.total) holder.append(h("p", {}, "There are no findings."));
  }
  await add();
  return [before, holder, more];
}

function timeline(items, first) {
  return [
    first && h("h2", {}, "Timeline"),
    first && h("p", {}, "Findings in the order they started. Choose one to see its evidence."),
    h("ol.timeline", {}, items.map((row) => h("li", {},
      h("time", {}, row.first_seen), sticker(row.severity), h("span.level", {}, row.severity),
      button(row.title, { select: row.id }, { kind: "link" })))),
  ].filter(Boolean);
}

const entry = (e) => h(".entry", {}, h("p", {}, e.action), h("p.meta", {}, `${e.sequence}. ${e.actor}, ${e.at}`));

function coverage(c) {
  return [
    h("h2", {}, "What was and was not checked"),
    h("p", {}, "Rules can only find what the logs recorded. Missing data is not a sign of safety."),
    h("table", {},
      h("thead", {}, h("tr", {}, ["Log data", "Result", "Rules that need it"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, c.checked.map((item) => h("tr", {},
        h("th", { scope: "row" }, item.data_source),
        h("td", { class: item.events ? "" : "gap" }, item.events ? `Checked ${item.events} events` : "Could not check: no such events"),
        h("td", {}, item.rules.join(", ")))))),
    c.warnings.length > 0 && [h("h2", {}, "Notes"), h("ul", {}, c.warnings.map((w) => h("li", {}, w)))],
    h("h2", {}, "Files read"),
    c.sources.map((s) => h(".entry", {},
      h("h3", {}, s.name),
      h("p", {}, `${s.events} events, ${s.bytes} bytes. From ${s.first} to ${s.last}.`),
      s.bad_records && h("p.gap", {}, `${s.bad_records} records could not be read.`),
      h("p.hash", {}, `SHA-256 ${s.sha256}`))),
    h("p.hash", {}, c.scanner),
  ];
}

function report(app, view) {
  const { case: open } = view;
  if (fill(app.page, "report", () => {
    app.left = h(".left");
    const send = () => ({
      "set-details": {
        client: document.getElementById("client").value,
        organization: document.getElementById("organization").value,
        prepared_by: document.getElementById("prepared").value,
      },
    });
    return h(".page", {},
      h("h2", {}, "Report"),
      app.left,
      h(".form", {},
        field("client", "Client", open.client, 200, send),
        field("organization", "Your organization", open.organization, 200, send),
        field("prepared", "Prepared by", open.prepared_by, 200, send)),
      h(".row", {},
        button("Save HTML report\u2026", { export: "html" }, { kind: "primary", id: "html" }),
        button("Save CSV table\u2026", { export: "csv" }, { id: "csv" }),
        button("Save JSON\u2026", { export: "json" }, { id: "json" })),
      h("p.meta", {}, open.masked
        ? "Likely passwords and keys were masked, but some can be missed. Logs also contain names and addresses. Read the report before sharing it."
        : "This case was scanned without masking, so it may contain passwords and keys. Read the report before sharing it."));
  })) app.left.shown = null;
  const left = open.active - open.reviewed;
  fill(app.left, [left, open.active, open.drafts], () => [
    left > 0 && h("p", {}, `${left} of ${open.active} findings are not reviewed yet. The report will say so.`),
    open.drafts > 0 && h("p.gap", {}, `${count(open.drafts, "review")} not recorded yet. The report will not include this work.`)]);
}
