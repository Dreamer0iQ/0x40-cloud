// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const INDEX_CSS_PATH = path.resolve(TEST_DIR, '../../index.css');

const SURFACE_TOKENS = [
  '--bg-primary',
  '--bg-secondary',
  '--bg-tertiary',
  '--bg-hover',
  '--bg-active',
] as const;

const FOREGROUND_TOKENS = [
  '--text-primary',
  '--text-secondary',
  '--text-tertiary',
  '--text-muted',
  '--accent-text',
  '--accent-success',
  '--accent-error',
] as const;

type Rgb = [number, number, number];

function parseHexToRgb(hex: string): Rgb {
  const cleaned = hex.trim().replace(/^#/, '');
  if (/^[0-9a-fA-F]{3}$/.test(cleaned)) {
    return [
      Number.parseInt(cleaned[0] + cleaned[0], 16),
      Number.parseInt(cleaned[1] + cleaned[1], 16),
      Number.parseInt(cleaned[2] + cleaned[2], 16),
    ];
  }
  if (/^[0-9a-fA-F]{6}$/.test(cleaned)) {
    return [
      Number.parseInt(cleaned.slice(0, 2), 16),
      Number.parseInt(cleaned.slice(2, 4), 16),
      Number.parseInt(cleaned.slice(4, 6), 16),
    ];
  }
  throw new Error(`Unsupported hex color token: "${hex}"`);
}

function linearizeChannel(channel255: number): number {
  const srgb = channel255 / 255;
  return srgb <= 0.04045 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
}

function relativeLuminance([r, g, b]: Rgb): number {
  return 0.2126 * linearizeChannel(r) + 0.7152 * linearizeChannel(g) + 0.0722 * linearizeChannel(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(parseHexToRgb(fgHex));
  const l2 = relativeLuminance(parseHexToRgb(bgHex));
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function compositeRgbaOverHex(fg: Rgb, alpha: number, bgHex: string): string {
  const [br, bg, bb] = parseHexToRgb(bgHex);
  const r = Math.round(fg[0] * alpha + br * (1 - alpha));
  const g = Math.round(fg[1] * alpha + bg * (1 - alpha));
  const b = Math.round(fg[2] * alpha + bb * (1 - alpha));
  return `#${[r, g, b].map((c) => c.toString(16).padStart(2, '0')).join('')}`;
}

function extractCssBlockTokens(css: string, selectorRegex: RegExp): Record<string, string> {
  const match = css.match(selectorRegex);
  if (!match || !match[1]) {
    throw new Error(`Could not locate CSS token block for ${selectorRegex}`);
  }
  const tokens: Record<string, string> = {};
  const propRe = /(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{3,6})\s*;/g;
  let propMatch: RegExpExecArray | null;
  while ((propMatch = propRe.exec(match[1])) !== null) {
    tokens[propMatch[1]] = propMatch[2];
  }
  return tokens;
}

describe('WCAG 2.1 AA design token contrast (src/index.css)', () => {
  const css = fs.readFileSync(INDEX_CSS_PATH, 'utf8');
  const darkTokens = extractCssBlockTokens(css, /:root\s*\{([\s\S]*?)\}/);
  const lightTokens = extractCssBlockTokens(css, /\[data-theme="light"\]\s*\{([\s\S]*?)\}/);

  it('meets >= 4.5:1 contrast for every dark theme text & semantic token across all 5 surface tiers', () => {
    for (const fg of FOREGROUND_TOKENS) {
      expect(darkTokens[fg], `Missing dark token ${fg}`).toBeDefined();
      for (const bg of SURFACE_TOKENS) {
        expect(darkTokens[bg], `Missing dark surface ${bg}`).toBeDefined();
        const ratio = contrastRatio(darkTokens[fg], darkTokens[bg]);
        expect(
          ratio,
          `Dark ${fg} (${darkTokens[fg]}) on ${bg} (${darkTokens[bg]}) = ${ratio.toFixed(2)}:1 (expected >= 4.5:1)`
        ).toBeGreaterThanOrEqual(4.5);
      }
    }

    // Verify expected upgraded dark tokens
    expect(darkTokens['--text-muted'].toUpperCase()).toBe('#91919D');
    expect(darkTokens['--text-tertiary'].toUpperCase()).toBe('#9898A4');
  });

  it('meets >= 4.5:1 contrast for every light theme text & semantic token across all 5 surface tiers and tinted banners', () => {
    for (const fg of FOREGROUND_TOKENS) {
      expect(lightTokens[fg], `Missing light token ${fg}`).toBeDefined();
      for (const bg of SURFACE_TOKENS) {
        expect(lightTokens[bg], `Missing light surface ${bg}`).toBeDefined();
        const ratio = contrastRatio(lightTokens[fg], lightTokens[bg]);
        expect(
          ratio,
          `Light ${fg} (${lightTokens[fg]}) on ${bg} (${lightTokens[bg]}) = ${ratio.toFixed(2)}:1 (expected >= 4.5:1)`
        ).toBeGreaterThanOrEqual(4.5);
      }
    }

    // Verify expected upgraded light semantic tokens
    expect(lightTokens['--accent-success'].toUpperCase()).toBe('#146C43');
    expect(lightTokens['--accent-error'].toUpperCase()).toBe('#B91C22');

    // Tinted status banners in light theme (e.g. rgba(48, 164, 108, 0.1) & rgba(229, 72, 77, 0.1) over --bg-secondary)
    const lightSuccessBannerBg = compositeRgbaOverHex([48, 164, 108], 0.1, lightTokens['--bg-secondary']);
    const lightErrorBannerBg = compositeRgbaOverHex([229, 72, 77], 0.1, lightTokens['--bg-secondary']);
    expect(contrastRatio(lightTokens['--accent-success'], lightSuccessBannerBg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(lightTokens['--accent-error'], lightErrorBannerBg)).toBeGreaterThanOrEqual(4.5);
  });
});
