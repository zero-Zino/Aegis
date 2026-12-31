// Hostile log text, contrast, names for screen readers, and window sizes.

import { wait } from "./app.mjs";

// Runs in the page and returns a list of problems.
function problems() {
  const found = new Set();
  const parts = (color) => { const m = color.match(/[\d.]+/g).map(Number); return [...m.slice(0, 3), m[3] ?? 1]; };
  const light = (color) => {
    const [r, g, b] = color.map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const words = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (words.nextNode()) {
    const element = words.currentNode.parentElement;
    const text = words.currentNode.data.trim();
    if (!text || !element.checkVisibility() || element.closest("option, .stickers, button:disabled")) continue;
    const layers = [];
    for (let e = element; e; e = e.parentElement) {
      const color = parts(getComputedStyle(e).backgroundColor);
      if (color[3] > 0) layers.unshift(color);
      if (color[3] === 1) break;
    }
    const back = layers.reduce((under, c) => under.map((v, i) => v * (1 - c[3]) + c[i] * c[3]), [0, 0, 0]);
    const [a, b] = [light(parts(getComputedStyle(element).color).slice(0, 3)), light(back)].sort((x, y) => y - x);
    if ((a + 0.05) / (b + 0.05) < 4.5) found.add(`low contrast: ${text.slice(0, 40)}`);
  }
  const visible = (selector) => [...document.querySelectorAll(selector)].filter((e) => e.checkVisibility());
  for (const e of visible("button, input, select, textarea")) {
    if (!e.textContent.trim() && !e.ariaLabel && !e.labels?.length) found.add(`no name: ${e.id}`);
  }
  for (const e of visible("button:not(.link)")) {
    if (e.scrollWidth > e.clientWidth + 1) found.add(`cut off: ${e.textContent}`);
  }
  const header = visible(".work header button, .work header h1, .saved").map((e) => [e.textContent, e.getBoundingClientRect()]);
  header.forEach(([name, a], i) => {
    if (a.right > innerWidth - 8) found.add(`at the window edge: ${name}`);
    for (const [other, b] of header.slice(i + 1)) {
      if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) found.add(`overlap: ${name}, ${other}`);
    }
  });
  return [...found];
}

export async function layout(app) {
  const { check, click, get, key, picture, size, theme } = app;
  const findings = () => app.until(`!!document.querySelector(".finding")`);
  const inspect = async (name) => {
    for (const scheme of ["dark", "light"]) {
      await theme(scheme);
      const list = await get(`(${problems})()`);
      check(`${name}, ${scheme}`, list.length === 0, list);
    }
  };
  const harmless = `window.hit === undefined && !document.querySelector("#app script, #app img")`;

  await size(1240, 800);
  check("a file from the command line is listed", (await app.count(".logs li")) === 1);
  await click("#scan");
  await findings();
  await wait(200);
  check("hostile text stays text", await get(`${harmless} && document.body.textContent.includes("<script>window.hit=1</script>")`));
  for (const tab of ["timeline", "coverage", "history"]) await click(`#tab-${tab}`);
  check("hostile text stays text on other tabs", await get(harmless));
  await click("#close");
  await click("#answer-discard");

  await inspect("start");
  await click("#rules");
  await inspect("rules");
  await click("#back");
  await app.replace("#reviewer", "Sam");
  await click("#demo");
  await findings();
  // The last two are what 200% scaling leaves of a Full HD and a small screen.
  for (const [width, height, scale] of [[1240, 800, 1], [860, 560, 1], [960, 500, 2], [620, 400, 2]]) {
    await size(width, height, scale);
    for (const tab of ["findings", "timeline", "coverage", "history", "report"]) {
      await click(`#tab-${tab}`);
      await inspect(`${tab} at ${width}x${height}`);
    }
    await click("#tab-findings");
    const room = await get(`document.querySelector("#list").clientHeight`);
    check(`the list has room at ${width}x${height}`, room >= 130, room);
    await picture(`light-${width}`);
  }

  await size(1240, 800);
  await get(`document.querySelector("#search").focus()`);
  const order = [];
  for (let i = 0; i < 5; i++) {
    await key("Tab");
    order.push(await get("document.activeElement.id"));
  }
  check("tab order", order.join() === "status,severity,density,next,list", order);
}
