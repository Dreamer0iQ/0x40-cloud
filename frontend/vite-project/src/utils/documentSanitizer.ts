import DOMPurify from 'dompurify';
import { sanitizeMarkdownHref } from './previewSafety';

const SAFE_DATA_IMAGE_URI_RE =
    /^data:image\/(?:png|jpe?g|gif|webp|bmp|avif);base64,[A-Za-z0-9+/=\s]+$/i;

const SAFE_CSS_DATA_URL_RE =
    /^['"]?data:(?:image\/(?:png|jpe?g|gif|webp|bmp|avif)|font\/(?:woff2?|ttf|otf)|application\/font-woff2?);base64,[A-Za-z0-9+/=\s]+['"]?$/i;

const FORBIDDEN_DOCX_TAGS = [
    'script',
    'iframe',
    'object',
    'embed',
    'form',
    'input',
    'button',
    'textarea',
    'select',
    'option',
    'meta',
    'base',
    'link',
    'style',
    'svg',
    'math',
    'audio',
    'video',
    'source',
    'applet',
    'frame',
    'frameset',
    'noscript',
];

const FORBIDDEN_DOCX_ATTRS = [
    'formaction',
    'xlink:href',
    'srcdoc',
    'autofocus',
    'autoplay',
    'ping',
    'background',
];

/**
 * Sanitizes CSS text extracted from docx-preview <style> blocks or inline styles:
 * - Strips any `</style` breakout sequence and `<` characters (preventing HTML breakout).
 * - Removes `@import` rules, IE `expression(...)`, `behavior`, and `-moz-binding`.
 * - Strips all external/relative/active `url(...)` references, allowing only safe base64
 *   raster image or font data URIs.
 */
export function sanitizeDocxCss(css: string): string {
    if (!css) return '';

    let cleaned = css;
    // Remove HTML comments, embedded script blocks, closing style tags, and any HTML-like tags
    // (preserving CSS child combinators like `.docx > p` which do not begin with `<`).
    cleaned = cleaned.replace(/<!--[\s\S]*?-->|<!--|-->/g, '');
    cleaned = cleaned.replace(/<\s*script\b[^>]*>[\s\S]*?<\/\s*script[^>]*>/gi, '');
    cleaned = cleaned.replace(/<\/\s*style[^>]*>/gi, '');
    cleaned = cleaned.replace(/<\/?[a-zA-Z][^>]*>/g, '');
    // '<' is never valid in standard CSS rules and could initiate an HTML tag inside <style>
    cleaned = cleaned.replace(/</g, '');
    // Block @import directives (external stylesheet fetches)
    cleaned = cleaned.replace(/@import\b[^;{}]*(?:;|$)/gi, '');
    // Block legacy scriptable CSS constructs (including nested parentheses)
    cleaned = cleaned.replace(/expression\s*\([^;{}]*/gi, 'none');
    cleaned = cleaned.replace(/(?:-moz-binding|behavior)\s*:[^;{}]*/gi, '');
    // Block external, relative, or active url(...) references
    cleaned = cleaned.replace(/url\s*\(([^)]*)\)/gi, (_match, rawInner: string) => {
        const inner = rawInner.trim();
        if (SAFE_CSS_DATA_URL_RE.test(inner)) {
            return `url(${inner})`;
        }
        return 'none';
    });

    return cleaned;
}

/**
 * Extracts and sanitizes only <style> text from a docx-preview style container,
 * returning a safe `<style>...</style>` block (or empty string).
 */
export function sanitizeDocxStyleContainer(styleContainer: HTMLElement): string {
    const styleNodes = styleContainer.querySelectorAll('style');
    const chunks: string[] = [];
    styleNodes.forEach((node) => {
        const safe = sanitizeDocxCss(node.textContent || '');
        if (safe.trim()) {
            chunks.push(safe);
        }
    });
    if (chunks.length === 0) return '';
    return `<style>${chunks.join('\n')}</style>`;
}

/**
 * Sanitizes HTML rendered by `docx-preview` using DOMPurify with a strict HTML
 * profile, stripping all active elements, event handlers, non-http(s)/mailto
 * links, external/SVG image sources, and unsafe inline CSS.
 */
export function sanitizeDocxHtml(rawHtml: string): string {
    const cleanRoot = DOMPurify.sanitize(rawHtml, {
        USE_PROFILES: { html: true },
        FORBID_TAGS: FORBIDDEN_DOCX_TAGS,
        FORBID_ATTR: FORBIDDEN_DOCX_ATTRS,
        ALLOW_DATA_ATTR: false,
        RETURN_DOM: true,
    }) as HTMLElement;

    const elements = cleanRoot.querySelectorAll('*');
    elements.forEach((el) => {
        const tag = el.tagName.toLowerCase();

        if (tag === 'a') {
            const rawHref = el.getAttribute('href');
            if (rawHref !== null) {
                if (rawHref.trim().startsWith('#')) {
                    el.setAttribute('href', rawHref.trim());
                } else {
                    const safeHref = sanitizeMarkdownHref(rawHref);
                    if (safeHref) {
                        el.setAttribute('href', safeHref);
                        el.setAttribute('target', '_blank');
                        el.setAttribute('rel', 'noopener noreferrer');
                    } else {
                        el.removeAttribute('href');
                    }
                }
            }
        }

        if (tag === 'img') {
            const rawSrc = (el.getAttribute('src') || '').trim();
            if (!SAFE_DATA_IMAGE_URI_RE.test(rawSrc)) {
                el.removeAttribute('src');
            }
            el.removeAttribute('srcset');
        }

        const inlineStyle = el.getAttribute('style');
        if (inlineStyle !== null) {
            const safeStyle = sanitizeDocxCss(inlineStyle);
            if (safeStyle.trim()) {
                el.setAttribute('style', safeStyle);
            } else {
                el.removeAttribute('style');
            }
        }
    });

    return cleanRoot.innerHTML;
}
