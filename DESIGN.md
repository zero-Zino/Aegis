---
name: Aegis Studio
description: The lid of a hacker's laptop, with the terminal beside it doing the work
colors:
  lid: "#1a1c22"
  lid-ink: "#f3f4f8"
  lid-soft: "#b4b9c8"
  hot-pink: "#ff4fa0"
  hot-pink-ink: "#25000f"
  prompt-green: "#63e695"
  critical-red: "#ff4d2e"
  high-yellow: "#ffd21f"
  medium-cyan: "#28d7e8"
  low-violet: "#b9a5ff"
  informational-grey: "#c4c9d6"
  terminal-dark: "#0d0f13"
  terminal-light: "#ffffff"
  ink-dark: "#eceef4"
  ink-light: "#1a1c22"
  shell: "#050805"
typography:
  headline:
    fontFamily: "Spline Sans Mono, Consolas, monospace"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.02em"
  title:
    fontFamily: "Spline Sans Mono, Consolas, monospace"
    fontSize: "19px"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Rubik, Segoe UI, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.5
  data:
    fontFamily: "Spline Sans Mono, Consolas, monospace"
    fontSize: "13.5px"
    fontWeight: 400
    lineHeight: 1.55
rounded:
  control: "7px"
  block: "8px"
  panel: "12px"
spacing:
  tight: "8px"
  control: "14px"
  pane: "24px"
components:
  button:
    rounded: "{rounded.control}"
    padding: "6px 14px"
    height: "36px"
  button-primary:
    backgroundColor: "{colors.hot-pink}"
    textColor: "{colors.hot-pink-ink}"
    rounded: "{rounded.control}"
    padding: "6px 14px"
  evidence:
    backgroundColor: "{colors.shell}"
    typography: "{typography.data}"
    rounded: "{rounded.block}"
---

# Design System: Aegis Studio

## Overview

**Creative North Star: "The Sticker Laptop"**

The left side is the lid of a hacker's laptop: a wordmark sticker, one die-cut sticker for each severity and a pixel ghost whose face is a command prompt. It says how serious the case is and what could not be checked. The right side is the terminal, where the work happens.

The playful part stays on the lid. The terminal is plain, dense and quiet, because people read evidence there. The user asked for "a hacker look but a little bit playful", and then for less play and more hacker.

**Key Characteristics:**

- Stickers for the summary, a terminal for the work
- One action colour, hot pink
- Shape and word beside every severity colour
- Code-style type for headings and data, a plain sans for explanations

## Colors

Bright sticker colours on graphite, with near-black or white for reading.

### Primary

- **Hot Pink** (#ff4fa0): the main action of a view, the wordmark and the selected row's tint. Its text is always Hot Pink Ink (#25000f), never white.

### Secondary

- **Prompt Green** (#63e695): the `>` of the lid's readout, the progress bar and field names in evidence. Never a status colour.

### Tertiary

- **Critical Red, High Yellow, Medium Cyan, Low Violet, Informational Grey**: severity only. High Yellow also marks a gap in what could be checked, and the band on a case that was changed outside Aegis.

### Neutral

- **Lid Graphite** (#1a1c22): the lid and window frame, in both themes.
- **Terminal** (#0d0f13 dark, #ffffff light): the work area, following the Windows theme.
- **Shell** (#050805 dark, #15201a light): the ground of evidence, always dark.

### Named Rules

**The Shape Rule.** Severity is never colour alone: star, triangle, circle, pill, square, with the word nearby.

**The One Pink Rule.** One hot pink button is offered at a time in each area. The others are outlined.

## Typography

**Display and Data Font:** Spline Sans Mono (Consolas as fallback)
**Body Font:** Rubik (Segoe UI as fallback)

Both are bundled under the OFL-1.1 licence, because Studio has no network access.

### Hierarchy

- **Headline** (600, 24px, 1.35): the title of the start, rules and progress screens.
- **Title** (600, 19px, 1.35): the open finding and page sections.
- **Section** (600, 15px): headings inside a finding.
- **Body** (400, 15px, 1.5): explanations and controls. Secondary text is 13.5px, and nothing readable is smaller than 12.5px.
- **Data** (400, 13.5px, 1.55): evidence, times, fingerprints and the lid's readout.

## Layout

The lid is 252px wide. Findings has two panes: the list, and the open finding with the decision fixed below it. At 1120px and narrower the lid becomes a strip on top. At 700px and narrower the panes stack. The smallest window is 620 by 400, which is what 200% scaling leaves on a small screen. List rows are 58px high, or 32px when compact.

## Elevation & Depth

Flat, separated by 1px lines and changes of ground. Only stickers and the question dialog have shadows, because only they lie on top of something.

## Shapes

Controls have gently curved corners (7px), evidence blocks 8px, and the terminal 12px at the top only. Stickers have a white die-cut edge and lean 2 degrees. Zero is drawn as a dashed outline, a place where no sticker is.

## Components

### Buttons

Quiet outlines (1.5px, 36px high) that fill slightly on hover. The primary button is solid hot pink. Focus is a 2px pink outline with a 2px gap. A disabled button keeps its outline and fades.

### Stickers

On the lid they show counts and are not buttons. The same shapes appear at 24px in the list and 20px in the text. They stick on once in 260ms, or not at all with reduced motion.

### Ghost Readout

Short facts, each starting with a green `>`, then a text progress bar such as `[###.......]`.

### Evidence

Always a dark terminal block. `>` is closed and `v` is open. Field names are green and values near-white. Log text is inserted as text, never as HTML.

### Decision

Three radio buttons, a note and **Record decision**, always in view below the finding. A draft reads "Not recorded yet" in the list.

## Do's and Don'ts

### Do:

- **Do** keep play on the lid and the work area plain.
- **Do** say what could not be checked wherever a result is shown.
- **Do** keep text contrast at 4.5 to 1 or better in both themes.
- **Do** run `scripts/screens/run.mjs` after changing a screen.

### Don't:

- **Don't** use a severity colour for anything except severity, a gap or a warning.
- **Don't** suggest that no findings means safe.
- **Don't** load fonts, pictures or scripts from outside the program.
- **Don't** put glow, scan lines or falling code behind text.
