// The first screen, the list of rules and the screen shown during work.

import { act, button, field, fill, h } from "./core.js";
import { ghost, sticker } from "./art.js";

const lid = (...content) => h("aside.lid", {}, h("p.wordmark", {}, "aegis"), ...content);

export function home(app, view) {
  const ready = view.logs.length > 0 && view.reviewer.trim() !== "";
  const named = view.reviewer.trim() !== "";
  if (app.screen !== "home") {
    app.screen = "home";
    app.root.className = "home";
    app.logs = h(".logs");
    app.policy = h(".policy");
    app.scan = button("Scan logs", "start-scan", { kind: "primary", id: "scan" });
    app.demo = button("Try a sample case", "start-demo", { id: "demo" });
    app.hint = h("p.hint", { id: "scan-hint" });
    app.root.replaceChildren(
      lid(
        ghost(),
        h("p", {}, h("strong", {}, "Everything stays on this computer.")),
        h("p", {}, "Logs are only read, never changed."),
        h("p.version", {}, `Version ${view.version}. Aegis uses a small set of documented rules. It does not detect every threat.`),
      ),
      h("main.terminal", {},
        h(".start", {},
          h("h1", {}, "Review Windows logs"),
          h("p.lead", {}, "Find what deserves attention, decide what matters and write a report."),
          h("section", { "aria-labelledby": "new" },
            h("h2", { id: "new" }, "New scan"),
            h("p", {}, "Add .evtx or .jsonl files, or drop them on this window."),
            h(".row", {},
              button("Add log files\u2026", "choose-logs", { id: "add" }),
              button("Add a folder\u2026", "choose-folder", { id: "add-folder" })),
            app.logs,
            h(".pair", {},
              field("title", "Case name", view.title, 120, (v) => ({ "set-title": v })),
              field("reviewer", "Your name", view.reviewer, 120, (v) => ({ "set-reviewer": v }),
                "Recorded with each decision.")),
            h("h3", {}, "Policy"),
            app.policy,
            h(".row.go", {}, app.scan, app.hint)),
          h("section", { "aria-labelledby": "other" },
            h("h2", { id: "other" }, "Or start here"),
            h(".row", {},
              button("Open a saved case\u2026", "choose-case", { id: "open" }),
              app.demo,
              button("See the rules", "show-rules", { id: "rules" }))))));
  }
  fill(app.logs, view.logs, () => view.logs.length > 0 && h("ul", { "aria-label": "Chosen logs" },
    view.logs.map((path, index) => h("li", {},
      h("span.path", { title: path }, path),
      button("Remove", { "remove-log": index }, { id: `remove-${index}`, "aria-label": `Remove ${path}` })))));
  fill(app.policy, view.policy, () => view.policy
    ? h(".row", {}, h("span.path", { title: view.policy }, view.policy), button("Remove policy", "clear-policy", { id: "policy" }))
    : h(".row", {}, button("Choose a policy\u2026", "choose-policy", { id: "policy" }), h("p.hint", {}, "Optional. The built-in settings are used.")));
  app.scan.disabled = !ready;
  app.demo.disabled = !named;
  app.hint.textContent = ready ? "" : view.logs.length ? "Enter your name first." : "Add at least one log first.";
}

export function working(app, view) {
  const { job } = view;
  if (app.screen !== "working") {
    app.screen = "working";
    app.root.className = "working";
    app.file = h("p.path");
    app.count = h("p.count");
    app.root.replaceChildren(h("main.terminal", {},
      h(".job", { role: "status" },
        ghost(),
        h("h1", {}, job.title),
        app.file,
        app.count,
        button("Cancel", "cancel", { id: "cancel" }))));
    document.getElementById("cancel").focus();
  }
  app.file.textContent = job.file || "\u00A0";
  app.count.textContent = job.file ? `File ${job.number} of ${job.total}, ${job.events} events read` : "\u00A0";
}

export function rules(app, view) {
  if (app.screen === "rules") return;
  app.screen = "rules";
  app.root.className = "rules";
  const { rules: list, passed, checks, problems } = view.rules;
  app.root.replaceChildren(
    lid(
      ghost(),
      h("p", {}, h("strong", {}, `${list.length} rules in use`)),
      h("p", {}, `${passed} of ${checks} built-in rule tests passed.`),
      button("Back", "hide-rules", { id: "back" })),
    h("main.terminal", { tabindex: "0", "aria-label": "Rules" },
      h(".page", {},
        h("h1", {}, "Rules in use"),
        problems.map((text) => h("p.warning", {}, text)),
        h("ul.cards", {}, list.map((rule) => h("li", {},
          h("h2", {}, sticker(rule.severity), rule.title),
          h("p", {}, rule.summary),
          h("dl.facts", {},
            h("dt", {}, "Severity"), h("dd", {}, rule.severity),
            h("dt", {}, "Needs"), h("dd", {}, rule.needs),
            rule.techniques.length > 0 && [h("dt", {}, "ATT&CK"), h("dd", {}, rule.techniques.join(", "))],
            h("dt", {}, "ID"), h("dd", {}, rule.id))))))));
  document.getElementById("back").focus();
}
