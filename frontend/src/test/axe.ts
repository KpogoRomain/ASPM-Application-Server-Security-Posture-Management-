import axe from "axe-core";
import { expect } from "vitest";

/**
 * Fails when axe finds a WCAG 2.0/2.1 A or AA problem in `root`. Colour contrast is skipped: jsdom has no layout
 * or computed colours, so axe cannot judge it here. (The palette is fixed in index.css.)
 */
export async function expectAccessible(root: Element = document.body) {
  const results = await axe.run(root, {
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
    rules: { "color-contrast": { enabled: false } },
  });
  const lines = results.violations.map((v) => `${v.id}: ${v.help} -> ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
  expect(lines).toEqual([]);
}
