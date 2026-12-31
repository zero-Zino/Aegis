// Chooses the screen, and handles messages, questions and shortcuts.

import { act, button, count, fill, h, onView, refresh } from "./core.js";
import { home, rules, working } from "./home.js";
import { showCase } from "./case.js";

const app = { root: document.getElementById("app"), screen: "" };
const notice = document.getElementById("notice");
const question = document.getElementById("question");
let view = null;

onView(async (next) => {
  view = next;
  document.title = next.case ? `${next.case.title || "Untitled case"} - Aegis Studio` : "Aegis Studio";
  fill(notice, next.notice, () => next.notice && h(".message", { class: next.notice.error ? "message error" : "message" },
    h("p", {}, next.notice.text), button("Dismiss", "dismiss", { id: "dismiss" })));
  if (next.job) working(app, next);
  else if (next.case) await showCase(app, next);
  else if (next.rules) rules(app, next);
  else home(app, next);
  ask(next.question);
});

function ask(asked) {
  if (!asked) {
    if (question.open) question.close();
    return;
  }
  const answer = (value) => ({ answer: value });
  fill(question, asked, () => [
    h("h2", { id: "question-title" }, asked.changed ? "Save this case first?" : "Leave without recording?"),
    asked.changed && h("p", {}, "It has changes that are not saved yet. Without saving, they are lost."),
    asked.drafts > 0 && h("p", {}, `${count(asked.drafts, "review")} started but not recorded. Saving does not include this work: go back and choose \u201CRecord decision\u201D to keep it.`),
    h(".row", {},
      asked.changed && button("Save", answer("save"), { kind: "primary", id: "answer-save" }),
      button("Go back", answer("go-back"), { id: "answer-back" }),
      button(asked.changed ? "Don\u2019t save" : "Leave anyway", answer("discard"), { id: "answer-discard" }))]);
  if (!question.open) question.showModal();
}

question.addEventListener("cancel", (event) => {
  event.preventDefault();
  act({ answer: "go-back" });
});

document.addEventListener("keydown", (event) => {
  if (!view || view.job || view.question) return;
  const key = event.key.toLowerCase();
  const findings = view.case?.tab === "findings";
  const handled = () => event.preventDefault();
  if (event.ctrlKey && !event.altKey && !event.shiftKey) {
    if (key === "o") { handled(); act("choose-case"); }
    else if (key === "s") { handled(); if (view.case) act("save"); }
    else if (key === "f") { handled(); if (findings) document.getElementById("search").focus(); }
    // Printing and reloading a browser page make no sense here.
    else if (key === "p" || key === "r") handled();
    else if (key === "enter" && findings) {
      handled();
      const record = document.getElementById("record");
      if (view.case.selected && record) act({ record: view.case.selected });
    }
  } else if (key === "f5") {
    handled();
  } else if (findings && (key === "arrowdown" || key === "arrowup") && document.activeElement === document.body) {
    // Arrow keys move through the list unless something else has the focus.
    handled();
    act({ step: key === "arrowdown" });
  }
});

// The browser's own menu offers nothing useful outside text.
document.addEventListener("contextmenu", (event) => {
  if (!event.target.closest("input, textarea") && getSelection().isCollapsed) event.preventDefault();
});

window.__TAURI__.event.listen("changed", refresh);
refresh();
