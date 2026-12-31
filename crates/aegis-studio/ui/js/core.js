// Talking to Rust, and building the page. Rust owns the state: the screens draw
// what `view` returns and send actions back.

const { invoke } = window.__TAURI__.core;

let draw = () => {};
let newest = 0;
let queue = Promise.resolve();
// Typed text that is still on its way. Only the last value of each field matters.
const typed = new Map();

export const ask = (command, args) => invoke(command, args);

/** Sets the function that draws a view. */
export function onView(callback) {
  draw = callback;
}

// Calls to Rust run one after another, so no answer can overtake another.
function run(call) {
  const number = ++newest;
  queue = queue.then(async () => {
    try {
      const view = await call();
      // A newer answer follows, unless this one is the newest.
      if (number === newest) await draw(view);
    } catch (error) {
      console.error(error);
    }
  });
  return queue;
}

export const refresh = () => run(() => invoke("view"));

function sendTyped() {
  for (const [name, action] of [...typed]) {
    typed.delete(name);
    run(() => invoke("act", { action }));
  }
}

/** Sends an action, after any text typed before it. */
export function act(action) {
  sendTyped();
  return run(() => invoke("act", { action }));
}

/** Sends text as it is typed, without piling up a call for every key. */
export function type(name, action) {
  const waiting = typed.size > 0;
  typed.set(name, action);
  if (!waiting) queue.then(sendTyped);
}

/** Creates an element. Text is always inserted as text, never as HTML. */
export function h(tag, attributes = {}, ...children) {
  const [name, ...classes] = tag.split(".");
  const element = document.createElement(name || "div");
  if (classes.length) element.className = classes.join(" ");
  for (const [key, value] of Object.entries(attributes)) {
    if (key.startsWith("on")) element.addEventListener(key.slice(2), value);
    else if (key === "value" || key === "checked" || key === "disabled") element[key] = value;
    else if (value === true) element.setAttribute(key, "");
    else if (value !== false && value != null) element.setAttribute(key, value);
  }
  element.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return element;
}

/** "1 review", "2 reviews". */
export const count = (number, word) => `${number.toLocaleString("en")} ${word}${number === 1 ? "" : "s"}`;

/** Replaces the content of a region when `key` changed, and keeps the focus. */
export function fill(region, key, build) {
  const text = JSON.stringify(key);
  if (region.shown === text) return false;
  region.shown = text;
  const active = region.contains(document.activeElement) ? document.activeElement.id : "";
  region.replaceChildren(...[build()].flat(Infinity).filter(Boolean));
  if (active) document.getElementById(active)?.focus({ preventScroll: true });
  return true;
}

export function button(label, action, options = {}) {
  const { kind = "", ...rest } = options;
  return h(`button${kind && `.${kind}`}`, {
    type: "button",
    onclick: () => (typeof action === "function" ? action() : act(action)),
    ...rest,
  }, label);
}

/** A labelled text box that sends its text while it is typed. */
export function field(id, label, value, limit, action, hint) {
  return h(".field", {},
    h("label", { for: id }, label),
    h("input", {
      id, value, maxlength: limit, type: "text", autocomplete: "off", spellcheck: "false",
      oninput: (event) => type(id, action(event.target.value)),
    }),
    hint && h("small", {}, hint),
  );
}
