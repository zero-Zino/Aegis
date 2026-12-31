// The list of findings, and the evidence and decision for one of them.

import { act, ask, button, fill, h, type } from "./core.js";
import { sticker } from "./art.js";

const PAGE = 200;
const DECISIONS = [["suspicious", "Suspicious"], ["expected", "Expected"], ["needs-follow-up", "Needs follow-up"]];
const capital = (text) => text[0].toUpperCase() + text.slice(1);
const severityLabel = (s) =>
  s === "informational" ? "Any severity" : s === "critical" ? "Critical only" : `${capital(s)} and above`;

export class Findings {
  constructor() {
    this.compact = false;
    this.pages = new Map();
    this.selected = null;
    this.build();
  }

  build() {
    const send = () => act({ "set-filter": this.filter() });
    this.search = h("input", {
      id: "search", type: "search", maxlength: 500, autocomplete: "off", spellcheck: "false",
      placeholder: "Search names, addresses, commands", "aria-label": "Search findings",
      oninput: () => type("search", { "set-filter": this.filter() }),
      // From the search box, Down goes to the results.
      onkeydown: (event) => {
        if (event.key === "ArrowDown") { event.preventDefault(); this.list.focus(); }
      },
    });
    this.status = h("select", { id: "status", "aria-label": "Review state", onchange: send });
    this.severity = h("select", { id: "severity", "aria-label": "Lowest severity", onchange: send });
    this.progress = h("p.progress");
    this.next = button("Next unreviewed", "next-unreviewed", { id: "next" });
    this.density = button("Compact rows", () => this.toggleDensity(), { id: "density", "aria-pressed": "false" });
    this.rows = h(".rows", { role: "presentation" });
    this.list = h(".list", {
      id: "list", role: "listbox", tabindex: "0", "aria-label": "Findings",
      onscroll: () => this.paint(),
      onkeydown: (event) => this.key(event),
    }, this.rows);
    this.empty = h("p.empty");
    this.detail = h("article.detail", { id: "detail", tabindex: "0", "aria-label": "Finding" });
    this.form = h(".decision");
    this.root = h(".findings", {},
      h("section.index", { "aria-label": "List of findings" },
        h(".filters", {}, this.search, this.status, this.severity),
        h(".tools", {}, this.progress, this.density, this.next),
        this.empty, this.list),
      h("section.open", { "aria-label": "Selected finding" }, this.detail, this.form));
    new ResizeObserver(() => this.paint()).observe(this.list);
  }

  filter() {
    return { text: this.search.value, severity: this.severity.value, status: JSON.parse(this.status.value) };
  }

  get rowHeight() {
    return this.compact ? 32 : 58;
  }

  toggleDensity() {
    this.compact = !this.compact;
    this.density.setAttribute("aria-pressed", String(this.compact));
    this.root.classList.toggle("compact", this.compact);
    this.rows.style.height = `${this.total * this.rowHeight}px`;
    this.rows.replaceChildren();
    this.reveal();
    this.paint();
  }

  key(event) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      act({ step: event.key === "ArrowDown" });
    } else if (event.key === "Enter") {
      event.preventDefault();
      this.form.querySelector("input")?.focus();
    }
  }

  async show(view) {
    const { case: open } = view;
    this.view = view;
    this.total = open.listed;
    if (document.activeElement !== this.search) this.search.value = open.filter.text;
    fill(this.status, open.statuses, () => open.statuses.map((s) =>
      h("option", { value: JSON.stringify(s.value) }, `${s.label} (${s.count})`)));
    fill(this.severity, 1, () => open.severities.map((s) => h("option", { value: s.value }, severityLabel(s.value))));
    this.status.value = JSON.stringify(open.filter.status);
    this.severity.value = open.filter.severity;
    this.progress.textContent = open.listed === open.active ? `${open.listed} listed` : `${open.listed} of ${open.findings} listed`;
    this.next.disabled = !open.more_to_review;
    this.empty.hidden = open.listed > 0;
    this.list.hidden = open.listed === 0;
    this.empty.textContent = open.findings ? "No finding matches these filters." : "No findings.";

    // Decisions and drafts change rows, so they are read again each time.
    const [first, details] = await Promise.all([this.load(0, true), ask("finding")]);
    if (!first) return;
    this.rows.style.height = `${this.total * this.rowHeight}px`;
    this.rows.replaceChildren();
    if (open.selected !== this.selected) {
      this.selected = open.selected;
      this.reveal();
    }
    this.paint();
    this.showDetails(details, open);
    this.showForm(details, open);
  }

  async load(page, fresh = false) {
    if (fresh) this.pages = new Map();
    if (this.pages.has(page)) return this.pages.get(page);
    const pages = this.pages;
    pages.set(page, null);
    const rows = await ask("rows", { start: page * PAGE });
    pages.set(page, rows ?? []);
    return pages.get(page);
  }

  /** Scrolls so that the selected row can be seen. */
  reveal() {
    const row = this.view?.case.row;
    if (row == null) return;
    const top = row * this.rowHeight;
    const { scrollTop, clientHeight } = this.list;
    if (top < scrollTop) this.list.scrollTop = top;
    else if (top + this.rowHeight > scrollTop + clientHeight) this.list.scrollTop = top + this.rowHeight - clientHeight;
  }

  /** Draws only the rows in view, however long the list is. */
  paint() {
    if (!this.view || !this.total) return;
    const first = Math.max(0, Math.floor(this.list.scrollTop / this.rowHeight) - 6);
    const last = Math.min(this.total, Math.ceil((this.list.scrollTop + this.list.clientHeight) / this.rowHeight) + 6);
    const present = new Map([...this.rows.children].map((e) => [Number(e.dataset.index), e]));
    for (const [index, element] of present) if (index < first || index >= last) element.remove();
    for (let index = first; index < last; index++) {
      if (present.has(index)) continue;
      const page = Math.floor(index / PAGE);
      const rows = this.pages.get(page);
      if (!rows) {
        // Null means it is already on its way.
        if (rows === undefined) this.load(page).then(() => this.paint());
        continue;
      }
      if (rows[index % PAGE]) this.rows.append(this.row(rows[index % PAGE], index));
    }
    const id = `row-${this.view.case.row}`;
    this.list.setAttribute("aria-activedescendant", id);
  }

  row(row, index) {
    const selected = row.id === this.view.case.selected;
    const element = h(".finding", {
      id: `row-${index}`, role: "option", "aria-selected": String(selected),
      "aria-setsize": this.total, "aria-posinset": index + 1, "data-index": index,
      "aria-label": `${row.title}, ${row.severity}, ${row.events}, ${row.state}`,
      onclick: () => act({ select: row.id }),
    },
      sticker(row.severity),
      h("span.title", { title: row.title }, row.title),
      h("span.about", {}, h("strong", {}, capital(row.severity)), ` ${row.events}, ${row.first_seen}`),
      h("span.state", { class: `state ${row.draft ? "draft" : row.decision ?? ""}` }, row.state));
    element.style.top = `${index * this.rowHeight}px`;
    return element;
  }

  showDetails(finding, open) {
    const key = finding && { ...finding, decision: 0, note: 0, pending: 0, recorded: 0 };
    const other = this.detail.finding !== finding?.id;
    this.detail.finding = finding?.id;
    fill(this.detail, [key, open.findings], () => (finding ? details(finding) : nothing(open)));
    if (other) this.detail.scrollTop = 0;
  }

  showForm(finding, open) {
    const { form } = this;
    form.hidden = !finding;
    if (!finding) return;
    const locked = open.problem != null;
    fill(form, [finding.id, locked], () => {
      if (locked) return h("p", {}, "Decisions cannot be recorded, because this case was changed outside Aegis.");
      const send = () => type("draft", {
        "set-draft": {
          id: finding.id,
          draft: { decision: form.querySelector("input[name=decision]:checked")?.value ?? null, note: form.querySelector("textarea").value },
        },
      });
      return [
        h("fieldset", {}, h("legend", {}, "Your decision"), DECISIONS.map(([value, label]) =>
          h("label.choice", {}, h("input", {
            type: "radio", name: "decision", id: `decision-${value}`, value, checked: finding.decision === value, onchange: send,
          }), h("span", {}, label)))),
        h("textarea", {
          id: "note", rows: 2, maxlength: 4000, value: finding.note, oninput: send, "aria-label": "Note",
          placeholder: "Why? For example: confirmed with the user by phone",
        }),
        h(".row", {},
          button("Record decision", { record: finding.id }, { kind: "primary", id: "record", title: "Ctrl+Enter" }),
          h("label.as", { for: "as" }, "as"),
          h("input", {
            id: "as", type: "text", maxlength: 120, autocomplete: "off", spellcheck: "false", value: this.view.reviewer,
            oninput: (event) => type("as", { "set-reviewer": event.target.value }),
          }),
          h("p.recorded", { role: "status" })),
      ];
    });
    if (locked) return;
    const { pending, decision, recorded } = finding;
    form.querySelector("#record").disabled = !(pending && decision && this.view.reviewer.trim());
    form.querySelector(".recorded").textContent = pending
      ? decision ? "Not recorded yet." : "Choose a decision to record this note."
      : recorded ? `Recorded by ${recorded.reviewer}, ${recorded.at}` : "";
  }
}

const nothing = (open) => h(".nothing", {}, open.findings
  ? [h("h2", {}, "No finding selected"), h("p", {}, "Choose one from the list.")]
  : [h("h2", {}, "The rules found nothing to report"),
     h("p", {}, "This does not prove that the computer is safe. Coverage shows what could not be checked."),
     button("Open Coverage", { "show-tab": "coverage" })]);

const pairs = (list, matched) => h("dl.fields", {}, list.map((p) => [
  h("dt", {}, p.name),
  h("dd", {}, p.value, matched && p.pattern && h("small", {}, `The rule looks for ${p.pattern}`)),
]));

function details(f) {
  const list = (title, items, tag = "ul") => items.length > 0 && [h("h3", {}, title), h(tag, {}, items.map((t) => h("li", {}, t)))];
  return [
    h("h2", {}, f.title),
    h("p.meta", {}, sticker(f.severity), h("strong", {}, capital(f.severity)),
      h("span", {}, `${f.events}, ${f.first_seen}${f.last_seen ? ` to ${f.last_seen}` : ""}`)),
    f.accepted && h("p.accepted", {}, f.accepted),
    f.summary && h("p.summary", {}, f.summary),
    list("What to check next", f.next_steps, "ol"),
    f.why && [h("h3", {}, "Why it matters"), h("p", {}, f.why)],
    list("Possible harmless causes", f.benign),
    h("h3", {}, "Evidence"),
    f.kept && h("p.meta", {}, f.kept),
    f.evidence.map((e, i) => h("details.event", {
      // The last event is often the decisive one.
      open: i === 0 || i === f.evidence.length - 1,
    },
      h("summary", {}, h("span", {}, e.time), h("span", {}, `${e.channel} ${e.event_id}`)),
      h("p", {}, `Record ${e.record} in ${e.source}, computer ${e.computer}`),
      e.matched.length > 0 && [h("h4", {}, "What matched"), pairs(e.matched, true)],
      h("h4", {}, "Event details"), pairs(e.fields))),
    h("h3", {}, "Rule"),
    h("dl.facts", {},
      h("dt", {}, "Rule"), h("dd", {}, `${f.rule_title} (version ${f.rule_version})`),
      h("dt", {}, "ID"), h("dd", {}, f.rule_id),
      f.techniques.length > 0 && [h("dt", {}, "MITRE ATT&CK"), h("dd", {}, f.techniques.join(", "))],
      h("dt", {}, "Finding"), h("dd", {}, f.id)),
  ];
}
