export type DecryptedPreviewKind = 'image' | 'pdf' | 'text' | 'binary';

export type PreviewKind =
    | 'image'
    | 'heic'
    | 'video'
    | 'audio'
    | 'pdf'
    | 'markdown'
    | 'spreadsheet'
    | 'docx'
    | 'text'
    | 'none';

export const MAX_CLIENT_PARSE_BYTES = 25 * 1024 * 1024; // 25 MiB cap for in-browser text/spreadsheet/HEIC/DOCX
export const MAX_PDF_PREVIEW_BYTES = 50 * 1024 * 1024; // 50 MiB cap for in-browser fetch+Blob PDF preview

const PREVIEW_IMAGE_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'avif', 'ico']);
const PREVIEW_HEIC_EXTS = new Set(['heic', 'heif']);
const PREVIEW_VIDEO_EXTS = new Set(['mp4', 'webm', 'ogv', 'mov', 'avi', 'mkv', 'm4v']);
const PREVIEW_AUDIO_EXTS = new Set(['mp3', 'wav', 'flac', 'ogg', 'm4a', 'aac', 'opus', 'wma']);
const PREVIEW_MARKDOWN_EXTS = new Set(['md', 'markdown', 'mdx']);
const PREVIEW_SPREADSHEET_EXTS = new Set(['xlsx', 'csv', 'tsv']);
const PREVIEW_TEXT_CODE_EXTS = new Set([
    'txt', 'json', 'xml', 'yaml', 'yml', 'log', 'toml', 'ini', 'conf', 'cfg', 'env',
    'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'html', 'htm', 'css', 'scss', 'sass', 'less',
    'py', 'go', 'java', 'kt', 'swift', 'c', 'cpp', 'cc', 'h', 'hpp', 'cs', 'rs', 'rb', 'php',
    'sh', 'bash', 'zsh', 'fish', 'ps1', 'sql', 'graphql', 'gql', 'vue', 'svelte',
    'gitignore', 'dockerignore', 'dockerfile', 'makefile', 'editorconfig', 'properties',
]);

/**
 * Strict allowlist of passive raster image MIME types safe to render in <img>
 * via client-created blob: URLs. Active XML/HTML formats (including
 * image/svg+xml) are explicitly excluded.
 */
export const SAFE_RASTER_IMAGE_MIMES = new Set<string>([
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
    'image/avif',
    'image/bmp',
]);

const SAFE_RASTER_IMAGE_EXT_TO_MIME: Record<string, string> = {
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    gif: 'image/gif',
    webp: 'image/webp',
    avif: 'image/avif',
    bmp: 'image/bmp',
};

const SAFE_TEXT_EXTS = new Set<string>([
    'txt', 'md', 'markdown', 'json', 'csv', 'log', 'yml', 'yaml', 'toml', 'xml',
    'ini', 'conf', 'env', 'sh', 'bash', 'zsh', 'js', 'jsx', 'ts', 'tsx', 'css',
    'scss', 'html', 'htm', 'go', 'py', 'rs', 'c', 'h', 'cpp', 'hpp', 'java',
    'rb', 'php', 'sql', 'dockerfile', 'makefile',
]);

const PDF_MAGIC_BYTES = [0x25, 0x50, 0x44, 0x46, 0x2d] as const; // "%PDF-"

/**
 * Checks whether the byte buffer starts with the exact 5-byte "%PDF-" header.
 */
export function hasPdfMagicBytes(bytes: Uint8Array): boolean {
    if (bytes.byteLength < PDF_MAGIC_BYTES.length) {
        return false;
    }
    for (let i = 0; i < PDF_MAGIC_BYTES.length; i++) {
        if (bytes[i] !== PDF_MAGIC_BYTES[i]) {
            return false;
        }
    }
    return true;
}

export function normalizeBaseMime(rawMime?: string): string {
    if (!rawMime) return '';
    return rawMime.split(';')[0].trim().toLowerCase();
}

export function getPreviewFileExt(filename: string): string {
    const clean = filename.split('/').pop()?.toLowerCase() || '';
    if (clean === 'dockerfile' || clean === 'makefile') return clean;
    const dot = clean.lastIndexOf('.');
    return dot >= 0 ? clean.slice(dot + 1) : '';
}

export function detectPreviewKind(filename: string, mimeType?: string): PreviewKind {
    const ext = getPreviewFileExt(filename);
    const mime = (mimeType || '').toLowerCase();

    if (PREVIEW_HEIC_EXTS.has(ext) || mime === 'image/heic' || mime === 'image/heif') return 'heic';
    if (
        PREVIEW_IMAGE_EXTS.has(ext) ||
        (mime.startsWith('image/') && !mime.includes('heic') && !mime.includes('heif'))
    ) {
        return 'image';
    }
    if (ext === 'ogg') {
        return mime.startsWith('video/') ? 'video' : 'audio';
    }
    if (PREVIEW_AUDIO_EXTS.has(ext) || mime.startsWith('audio/')) return 'audio';
    if (PREVIEW_VIDEO_EXTS.has(ext) || mime.startsWith('video/')) return 'video';
    if (ext === 'pdf' || mime === 'application/pdf') return 'pdf';
    if (ext === 'docx') return 'docx';
    if (PREVIEW_SPREADSHEET_EXTS.has(ext)) return 'spreadsheet';
    if (PREVIEW_MARKDOWN_EXTS.has(ext) || mime === 'text/markdown') return 'markdown';
    if (
        PREVIEW_TEXT_CODE_EXTS.has(ext) ||
        mime.startsWith('text/') ||
        mime === 'application/json' ||
        mime === 'application/xml'
    ) {
        return 'text';
    }
    return 'none';
}

/**
 * Returns true ONLY for media formats streamed directly by the browser via
 * HTTP Range 206 (<video>, <audio>, <img>). PDFs are fetched in full as a Blob
 * (capped at 50 MiB) and are explicitly NOT streamable.
 */
export function isStreamableFile(filename: string, mimeType?: string): boolean {
    const kind = detectPreviewKind(filename, mimeType);
    return kind === 'video' || kind === 'audio' || kind === 'image';
}

export function getMaxPreviewBytes(filename: string, mimeType?: string): number {
    const kind = detectPreviewKind(filename, mimeType);
    if (kind === 'video' || kind === 'audio' || kind === 'image') {
        return Number.POSITIVE_INFINITY;
    }
    if (kind === 'pdf') {
        return MAX_PDF_PREVIEW_BYTES;
    }
    return MAX_CLIENT_PARSE_BYTES;
}

/**
 * Returns a safe passive raster image MIME type for <img> rendering, or null
 * if the file is not a supported raster image (SVG/XML/HTML are always rejected).
 */
export function resolveSafeRasterImageMime(filename: string, rawMime?: string): string | null {
    const ext = getPreviewFileExt(filename);
    const mime = normalizeBaseMime(rawMime);

    // Explicitly block SVG and any XML/HTML MIME regardless of extension or server header.
    if (
        ext === 'svg' ||
        ext === 'svgz' ||
        mime === 'image/svg+xml' ||
        mime === 'text/html' ||
        mime === 'text/xml' ||
        mime === 'application/xml' ||
        mime.endsWith('+xml')
    ) {
        return null;
    }

    if (SAFE_RASTER_IMAGE_MIMES.has(mime)) {
        return mime;
    }

    const extMime = SAFE_RASTER_IMAGE_EXT_TO_MIME[ext];
    if (extMime) {
        return extMime;
    }

    return null;
}

/**
 * Pre-decryption preview kind hint (used only to decide whether a "Preview"
 * action can be offered before ciphertext is decrypted). Never trusts SVG or
 * active XML/HTML MIME types as image or PDF.
 */
export function detectDecryptedPreviewKindHint(
    filename: string,
    rawMime?: string
): DecryptedPreviewKind {
    const ext = getPreviewFileExt(filename);
    const mime = normalizeBaseMime(rawMime);

    if (ext === 'pdf' || mime === 'application/pdf') {
        return 'pdf';
    }

    if (resolveSafeRasterImageMime(filename, rawMime) !== null) {
        return 'image';
    }

    if (
        ext !== 'svg' &&
        ext !== 'svgz' &&
        (SAFE_TEXT_EXTS.has(ext) ||
            mime === 'text/plain' ||
            mime === 'text/markdown' ||
            mime === 'text/csv' ||
            mime === 'application/json')
    ) {
        return 'text';
    }

    return 'binary';
}

export interface ClassifiedDecryptedPreview {
    kind: DecryptedPreviewKind;
    /** Safe MIME type to pass to `new Blob([bytes], { type })`. Never echoes untrusted active MIME. */
    blobMime: string;
}

/**
 * Classifies already-decrypted plaintext bytes for in-browser preview:
 * - PDF candidates MUST start with `%PDF-` magic bytes; otherwise they are
 *   downgraded to download-only `'binary'` (`application/octet-stream`).
 *   Valid PDFs always force `blobMime = 'application/pdf'`.
 * - Images are restricted strictly to passive raster types (no SVG/XML/HTML).
 * - Text/binary downloads always use `'application/octet-stream'` for the Blob
 *   so navigating to the `blob:` URL cannot execute HTML/XML/SVG scripts.
 */
export function classifyDecryptedPreview(
    filename: string,
    rawMime: string | undefined,
    plaintextBytes: Uint8Array
): ClassifiedDecryptedPreview {
    const ext = getPreviewFileExt(filename);
    const mime = normalizeBaseMime(rawMime);

    if (ext === 'pdf' || mime === 'application/pdf') {
        if (hasPdfMagicBytes(plaintextBytes)) {
            return { kind: 'pdf', blobMime: 'application/pdf' };
        }
        return { kind: 'binary', blobMime: 'application/octet-stream' };
    }

    const safeImageMime = resolveSafeRasterImageMime(filename, rawMime);
    if (safeImageMime !== null) {
        return { kind: 'image', blobMime: safeImageMime };
    }

    const hint = detectDecryptedPreviewKindHint(filename, rawMime);
    if (hint === 'text') {
        return { kind: 'text', blobMime: 'application/octet-stream' };
    }

    return { kind: 'binary', blobMime: 'application/octet-stream' };
}

/**
 * Validates Markdown link targets, permitting only http:, https:, and mailto:
 * URLs (blocking javascript:, vbscript:, data:, file:, and relative /api/ hits).
 */
export function sanitizeMarkdownHref(href?: string): string | null {
    if (!href) return null;
    // Strip ASCII control characters / surrounding whitespace to defeat scheme obfuscation
    let trimmed = '';
    for (let i = 0; i < href.length; i++) {
        const code = href.charCodeAt(i);
        if (code > 0x1f && code !== 0x7f) {
            trimmed += href[i];
        }
    }
    trimmed = trimmed.trim();
    if (!trimmed) return null;

    try {
        const parsed = new URL(trimmed);
        if (
            parsed.protocol === 'http:' ||
            parsed.protocol === 'https:' ||
            parsed.protocol === 'mailto:'
        ) {
            return parsed.href;
        }
        return null;
    } catch {
        return null;
    }
}

export interface ZipSizeInspection {
    valid: boolean;
    totalUncompressed: number;
    entryCount: number;
    reason?: string;
}

const MAX_ZIP_ENTRIES = 5000;

/**
 * Inspects a ZIP archive's Central Directory (used for .docx and .xlsx files)
 * to compute the declared total uncompressed size before client-side parsing,
 * preventing ZIP decompression bombs in browser RAM.
 */
export function inspectZipUncompressedSize(
    buffer: ArrayBuffer,
    maxUncompressedBytes: number
): ZipSizeInspection {
    const view = new DataView(buffer);
    const len = buffer.byteLength;

    if (len < 22) {
        return { valid: false, totalUncompressed: 0, entryCount: 0, reason: 'Archive too small' };
    }

    // Search backwards for End of Central Directory signature (0x06054b50)
    const minOffset = Math.max(0, len - 65557);
    let eocdOffset = -1;
    for (let pos = len - 22; pos >= minOffset; pos--) {
        if (view.getUint32(pos, true) === 0x06054b50) {
            const commentLen = view.getUint16(pos + 20, true);
            if (pos + 22 + commentLen === len) {
                eocdOffset = pos;
                break;
            }
        }
    }

    if (eocdOffset < 0) {
        return {
            valid: false,
            totalUncompressed: 0,
            entryCount: 0,
            reason: 'Missing ZIP End of Central Directory',
        };
    }

    const entryCount = view.getUint16(eocdOffset + 10, true);
    const cdSize = view.getUint32(eocdOffset + 12, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);

    if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
        return {
            valid: false,
            totalUncompressed: 0,
            entryCount,
            reason: 'ZIP64 archives are not supported for in-browser preview',
        };
    }

    if (entryCount > MAX_ZIP_ENTRIES) {
        return {
            valid: false,
            totalUncompressed: 0,
            entryCount,
            reason: `Archive contains too many entries (${entryCount})`,
        };
    }

    if (cdOffset + cdSize > len) {
        return {
            valid: false,
            totalUncompressed: 0,
            entryCount,
            reason: 'Corrupt ZIP central directory bounds',
        };
    }

    let cursor = cdOffset;
    let totalUncompressed = 0;

    for (let i = 0; i < entryCount; i++) {
        if (cursor + 46 > len || view.getUint32(cursor, true) !== 0x02014b50) {
            return {
                valid: false,
                totalUncompressed,
                entryCount: i,
                reason: 'Invalid ZIP central directory entry',
            };
        }

        const uncompressedSize = view.getUint32(cursor + 24, true);
        if (uncompressedSize === 0xffffffff) {
            return {
                valid: false,
                totalUncompressed,
                entryCount: i,
                reason: 'ZIP64 entry exceeds in-browser preview cap',
            };
        }

        totalUncompressed += uncompressedSize;
        if (totalUncompressed > maxUncompressedBytes) {
            return {
                valid: false,
                totalUncompressed,
                entryCount: i + 1,
                reason: 'Uncompressed document exceeds browser safety limit',
            };
        }

        const nameLen = view.getUint16(cursor + 28, true);
        const extraLen = view.getUint16(cursor + 30, true);
        const commentLen = view.getUint16(cursor + 32, true);
        cursor += 46 + nameLen + extraLen + commentLen;
    }

    return { valid: true, totalUncompressed, entryCount };
}

function makeAbortError(signal: AbortSignal): Error {
    if (signal.reason instanceof Error) {
        return signal.reason;
    }
    if (typeof DOMException !== 'undefined') {
        return new DOMException('The operation was aborted.', 'AbortError');
    }
    const err = new Error('The operation was aborted.');
    err.name = 'AbortError';
    return err;
}

/**
 * Reads a Fetch Response body into an ArrayBuffer while strictly enforcing a
 * byte cap (`maxBytes`). Rejects upfront when `Content-Length > maxBytes` and
 * reads `resp.body` incrementally so chunked responses without `Content-Length`
 * cancel immediately and throw `Error('PREVIEW_TOO_LARGE')` without buffering
 * unbounded data into browser RAM.
 */
export async function readResponseBounded(
    resp: Response,
    maxBytes: number,
    signal?: AbortSignal
): Promise<ArrayBuffer> {
    if (signal?.aborted) {
        throw makeAbortError(signal);
    }

    const rawContentLength = resp.headers?.get('content-length');
    if (rawContentLength !== null && rawContentLength !== undefined && rawContentLength !== '') {
        const parsedLength = Number(rawContentLength);
        if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
            if (resp.body && typeof resp.body.cancel === 'function') {
                await resp.body.cancel().catch(() => {});
            }
            throw new Error('PREVIEW_TOO_LARGE');
        }
    }

    if (resp.body && typeof resp.body.getReader === 'function') {
        const reader = resp.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;

        const onAbort = () => {
            void reader.cancel().catch(() => {});
        };
        signal?.addEventListener('abort', onAbort, { once: true });

        try {
            while (true) {
                if (signal?.aborted) {
                    await reader.cancel().catch(() => {});
                    throw makeAbortError(signal);
                }
                const { done, value } = await reader.read();
                if (signal?.aborted) {
                    await reader.cancel().catch(() => {});
                    throw makeAbortError(signal);
                }
                if (done) {
                    break;
                }
                if (value && value.byteLength > 0) {
                    total += value.byteLength;
                    if (total > maxBytes) {
                        await reader.cancel().catch(() => {});
                        throw new Error('PREVIEW_TOO_LARGE');
                    }
                    chunks.push(value);
                }
            }
        } finally {
            signal?.removeEventListener('abort', onAbort);
            try {
                reader.releaseLock();
            } catch {
                // Ignore if stream was already released or canceled
            }
        }

        if (chunks.length === 0) {
            return new ArrayBuffer(0);
        }
        if (
            chunks.length === 1 &&
            chunks[0].byteOffset === 0 &&
            chunks[0].byteLength === chunks[0].buffer.byteLength &&
            !(
                typeof SharedArrayBuffer !== 'undefined' &&
                chunks[0].buffer instanceof SharedArrayBuffer
            )
        ) {
            return chunks[0].buffer as ArrayBuffer;
        }

        const merged = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
            merged.set(chunk, offset);
            offset += chunk.byteLength;
        }
        return merged.buffer;
    }

    // Fallback when resp.body is absent (e.g. minimal jsdom fetch mocks)
    const buf = await resp.arrayBuffer();
    if (signal?.aborted) {
        throw makeAbortError(signal);
    }
    if (buf.byteLength > maxBytes) {
        throw new Error('PREVIEW_TOO_LARGE');
    }
    return buf;
}
