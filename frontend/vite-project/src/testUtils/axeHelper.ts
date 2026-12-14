import axe, { type RunOptions } from 'axe-core';
import { expect } from 'vitest';

export async function expectNoAxeViolations(
  container: Element,
  options?: { allowOutsideLandmark?: boolean }
): Promise<void> {
  const rules: NonNullable<RunOptions['rules']> = {
    // jsdom has no CSS/canvas layout engine to compute real contrast ratios
    'color-contrast': { enabled: false },
  };
  if (options?.allowOutsideLandmark) {
    rules.region = { enabled: false };
  }

  const results = await axe.run(container, { rules, iframes: false });
  const summary = results.violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => ({
      target: n.target,
      html: n.html,
      failureSummary: n.failureSummary,
    })),
  }));
  expect(summary).toEqual([]);
}
