// Stickers and the ghost, drawn as SVG so no picture files are needed.

const NS = "http://www.w3.org/2000/svg";

function svg(size, children, className = "") {
  const [width, height] = size;
  const root = document.createElementNS(NS, "svg");
  root.setAttribute("viewBox", `0 0 ${width} ${height}`);
  root.setAttribute("aria-hidden", "true");
  root.setAttribute("class", className);
  for (const [name, attributes] of children) {
    const child = document.createElementNS(NS, name);
    for (const [key, value] of Object.entries(attributes)) child.setAttribute(key, value);
    root.append(child);
  }
  return root;
}

const star = Array.from({ length: 24 }, (_, i) => {
  const [r, a] = [i % 2 ? 36 : 46, (i * Math.PI) / 12];
  return `${(50 + r * Math.cos(a)).toFixed(1)} ${(50 + r * Math.sin(a)).toFixed(1)}`;
}).join("L");

// One shape for each severity, so colour is never the only sign.
const SHAPES = {
  critical: `M${star}z`,
  high: "M50 8L95 90H5z",
  medium: "M50 6A44 44 0 1 1 49.9 6z",
  low: "M18 20H82Q94 20 94 50T82 80H18Q6 80 6 50T18 20z",
  informational: "M12 12H88V88H12z",
};

/** The sticker for a severity. */
export const sticker = (severity) =>
  svg([100, 100], [["path", { d: SHAPES[severity] ?? SHAPES.informational }]], `sticker ${severity}`);

const GHOST = [
  "....wwwwww....",
  "..wwwwwwwwww..",
  ".wwwwwwwwwwww.",
  ".wwwwwwwwwwww.",
  "wwgwwwwwwwwwww",
  "wwwgwwwwwwwwww",
  "wwwwgwwwwwwwww",
  "wwwgwwwwwwwwww",
  "wwgwwwggggwwww",
  "wwwwwwwwwwwwww",
  "wwwwwwwwwwwwww",
  "ww.www..www.ww",
  "w...w....w...w",
];

/** A ghost whose face is a command prompt. */
export function ghost() {
  const parts = { w: "", g: "" };
  GHOST.forEach((row, y) => [...row].forEach((cell, x) => {
    if (cell in parts) parts[cell] += `M${x} ${y}h1v1h-1z`;
  }));
  return svg([14, 13], [
    ["path", { d: parts.w, class: "sheet" }],
    ["path", { d: parts.g, class: "face" }],
  ], "ghost");
}
