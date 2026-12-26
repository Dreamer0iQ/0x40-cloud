// @vitest-environment node
import { describe, it, expect, vi } from 'vitest';
import {
    hasPdfMagicBytes,
    resolveSafeRasterImageMime,
    classifyDecryptedPreview,
    detectDecryptedPreviewKindHint,
    sanitizeMarkdownHref,
    inspectZipUncompressedSize,
    detectPreviewKind,
    isStreamableFile,
    getMaxPreviewBytes,
    readResponseBounded,
    MAX_PDF_PREVIEW_BYTES,
    MAX_CLIENT_PARSE_BYTES,
} from '../previewSafety';

function buildMinimalZipWithDeclaredUncompressedSize(uncompressedSize: number): ArrayBuffer {
    const filename = new TextEncoder().encode('word/document.xml');
    const localHeaderLen = 30 + filename.length;
    const cdOffset = localHeaderLen;
    const cdLen = 46 + filename.length;
    const totalLen = localHeaderLen + cdLen + 22;

    const buf = new ArrayBuffer(totalLen);
    const view = new DataView(buf);
    const bytes = new Uint8Array(buf);

    // Local file header
    view.setUint32(0, 0x04034b50, true);
    view.setUint16(26, filename.length, true);
    bytes.set(filename, 30);

    // Central Directory header
    view.setUint32(cdOffset, 0x02014b50, true);
    view.setUint32(cdOffset + 24, uncompressedSize, true);
    view.setUint16(cdOffset + 28, filename.length, true);
    bytes.set(filename, cdOffset + 46);

    // End of Central Directory (EOCD)
    const eocdOffset = cdOffset + cdLen;
    view.setUint32(eocdOffset, 0x06054b50, true);
    view.setUint16(eocdOffset + 10, 1, true);
    view.setUint32(eocdOffset + 12, cdLen, true);
    view.setUint32(eocdOffset + 16, cdOffset, true);

    return buf;
}

describe('hasPdfMagicBytes (SEC-01, SEC-45)', () => {
    it('accepts buffers starting with exact %PDF- magic bytes', () => {
        const pdfBytes = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n');
        expect(hasPdfMagicBytes(pdfBytes)).toBe(true);
    });

    it('rejects XHTML, XML, SVG, HTML, empty, and short buffers', () => {
        expect(hasPdfMagicBytes(new TextEncoder().encode('<?xml version="1.0"?>'))).toBe(false);
        expect(hasPdfMagicBytes(new TextEncoder().encode('<html><script>alert(1)</script></html>'))).toBe(false);
        expect(hasPdfMagicBytes(new TextEncoder().encode(' %PDF-1.7'))).toBe(false);
        expect(hasPdfMagicBytes(new TextEncoder().encode('%PDF'))).toBe(false);
        expect(hasPdfMagicBytes(new Uint8Array(0))).toBe(false);
    });
});

describe('resolveSafeRasterImageMime & classifyDecryptedPreview (SEC-01)', () => {
    it('allows passive raster image types and rejects SVG / XML / HTML', () => {
        expect(resolveSafeRasterImageMime('photo.jpg', 'image/jpeg')).toBe('image/jpeg');
        expect(resolveSafeRasterImageMime('photo.png', 'application/octet-stream')).toBe('image/png');
        expect(resolveSafeRasterImageMime('anim.webp', 'image/webp; charset=binary')).toBe('image/webp');
        expect(resolveSafeRasterImageMime('pic.avif', undefined)).toBe('image/avif');
        expect(resolveSafeRasterImageMime('icon.bmp', '')).toBe('image/bmp');
        expect(resolveSafeRasterImageMime('meme.gif', 'image/gif')).toBe('image/gif');

        // Active XML / SVG / HTML MUST always be rejected
        expect(resolveSafeRasterImageMime('vector.svg', 'image/svg+xml')).toBeNull();
        expect(resolveSafeRasterImageMime('vector.svg', 'image/png')).toBeNull();
        expect(resolveSafeRasterImageMime('spoof.png', 'image/svg+xml')).toBeNull();
        expect(resolveSafeRasterImageMime('spoof.png', 'application/vnd.wap.xhtml+xml')).toBeNull();
        expect(resolveSafeRasterImageMime('spoof.png', 'text/xml; charset=utf-8')).toBeNull();
        expect(resolveSafeRasterImageMime('spoof.png', 'text/html')).toBeNull();
    });

    it('forces application/pdf for valid %PDF- payloads regardless of malicious server mime_type', () => {
        const validPdf = new TextEncoder().encode('%PDF-1.4\n%...');
        const classified = classifyDecryptedPreview(
            'invoice.pdf',
            'application/vnd.wap.xhtml+xml',
            validPdf
        );
        expect(classified).toEqual({ kind: 'pdf', blobMime: 'application/pdf' });
    });

    it('downgrades forged .pdf files without %PDF- magic bytes to download-only binary', () => {
        const xhtmlPayload = new TextEncoder().encode(
            '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>'
        );
        expect(
            classifyDecryptedPreview('invoice.pdf', 'application/vnd.wap.xhtml+xml', xhtmlPayload)
        ).toEqual({ kind: 'binary', blobMime: 'application/octet-stream' });

        expect(
            classifyDecryptedPreview('invoice.pdf', 'text/xml; charset=utf-8', xhtmlPayload)
        ).toEqual({ kind: 'binary', blobMime: 'application/octet-stream' });

        expect(
            classifyDecryptedPreview('invoice.pdf', 'application/pdf', xhtmlPayload)
        ).toEqual({ kind: 'binary', blobMime: 'application/octet-stream' });
    });

    it('downgrades .svg decrypted files to download-only binary (never image or iframe)', () => {
        const svgPayload = new TextEncoder().encode('<svg onload="alert(1)"></svg>');
        expect(classifyDecryptedPreview('diagram.svg', 'image/svg+xml', svgPayload)).toEqual({
            kind: 'binary',
            blobMime: 'application/octet-stream',
        });
        expect(detectDecryptedPreviewKindHint('diagram.svg', 'image/svg+xml')).toBe('binary');
    });

    it('uses application/octet-stream for text download blobs so active HTML/XML never renders via blob URL', () => {
        const htmlBytes = new TextEncoder().encode('<script>alert(1)</script>');
        expect(classifyDecryptedPreview('page.html', 'text/html', htmlBytes)).toEqual({
            kind: 'text',
            blobMime: 'application/octet-stream',
        });
    });

    it('preserves Blob contents when source Uint8Array is zeroized after construction (SEC-43)', async () => {
        const plain = new TextEncoder().encode('%PDF-1.7\nsecret');
        const blob = new Blob([plain], { type: 'application/pdf' });
        plain.fill(0);
        expect(Array.from(plain).every((b) => b === 0)).toBe(true);
        const recovered = new Uint8Array(await blob.arrayBuffer());
        expect(new TextDecoder().decode(recovered)).toBe('%PDF-1.7\nsecret');
    });
});

describe('sanitizeMarkdownHref (SEC-70)', () => {
    it('permits http, https, and mailto URLs', () => {
        expect(sanitizeMarkdownHref('https://example.com/docs?a=1')).toBe('https://example.com/docs?a=1');
        expect(sanitizeMarkdownHref('http://example.org')).toBe('http://example.org/');
        expect(sanitizeMarkdownHref('mailto:security@example.com')).toBe('mailto:security@example.com');
    });

    it('blocks javascript:, vbscript:, data:, file:, and relative /api/ paths', () => {
        expect(sanitizeMarkdownHref('javascript:alert(1)')).toBeNull();
        expect(sanitizeMarkdownHref('  JaVaScRiPt:\n\talert(1)')).toBeNull();
        expect(sanitizeMarkdownHref('vbscript:msgbox(1)')).toBeNull();
        expect(sanitizeMarkdownHref('data:text/html,<script>alert(1)</script>')).toBeNull();
        expect(sanitizeMarkdownHref('file:///etc/passwd')).toBeNull();
        expect(sanitizeMarkdownHref('/api/files/123/download')).toBeNull();
        expect(sanitizeMarkdownHref('')).toBeNull();
        expect(sanitizeMarkdownHref(undefined)).toBeNull();
    });
});

describe('inspectZipUncompressedSize (SEC-44)', () => {
    it('accepts archives within the uncompressed size cap', () => {
        const zipBuf = buildMinimalZipWithDeclaredUncompressedSize(1024 * 1024);
        const res = inspectZipUncompressedSize(zipBuf, 50 * 1024 * 1024);
        expect(res.valid).toBe(true);
        expect(res.totalUncompressed).toBe(1024 * 1024);
        expect(res.entryCount).toBe(1);
    });

    it('rejects ZIP bombs whose declared uncompressed size exceeds the cap', () => {
        const zipBuf = buildMinimalZipWithDeclaredUncompressedSize(200 * 1024 * 1024);
        const res = inspectZipUncompressedSize(zipBuf, 50 * 1024 * 1024);
        expect(res.valid).toBe(false);
    });

    it('rejects non-ZIP or truncated buffers', () => {
        const garbage = new TextEncoder().encode('not a zip archive').buffer;
        expect(inspectZipUncompressedSize(garbage, 50 * 1024 * 1024).valid).toBe(false);
    });
});

describe('detectPreviewKind, isStreamableFile & getMaxPreviewBytes', () => {
    it('classifies images, videos, audio, pdf, markdown, office, and unsupported files', () => {
        expect(detectPreviewKind('clip.mp4', 'video/mp4')).toBe('video');
        expect(detectPreviewKind('song.mp3', 'audio/mpeg')).toBe('audio');
        expect(detectPreviewKind('photo.png', 'image/png')).toBe('image');
        expect(detectPreviewKind('report.pdf', 'application/pdf')).toBe('pdf');
        expect(detectPreviewKind('README.md', 'text/markdown')).toBe('markdown');
        expect(detectPreviewKind('doc.docx', 'application/octet-stream')).toBe('docx');
        expect(detectPreviewKind('sheet.xlsx', 'application/octet-stream')).toBe('spreadsheet');
        expect(detectPreviewKind('archive.bin', 'application/octet-stream')).toBe('none');
    });

    it('treats video/audio/image as streamable and PDF/Markdown/Office as NOT Range-206 streamable', () => {
        expect(isStreamableFile('movie.mp4', 'video/mp4')).toBe(true);
        expect(isStreamableFile('track.flac', 'audio/flac')).toBe(true);
        expect(isStreamableFile('photo.jpg', 'image/jpeg')).toBe(true);
        // PDF is fetched as a whole Blob capped at 50 MiB, NOT Range-206 streamed
        expect(isStreamableFile('manual.pdf', 'application/pdf')).toBe(false);
        expect(isStreamableFile('notes.md', 'text/markdown')).toBe(false);
        expect(isStreamableFile('doc.docx', 'application/octet-stream')).toBe(false);
        expect(isStreamableFile('archive.bin', 'application/octet-stream')).toBe(false);
    });

    it('enforces 50 MiB cap for PDFs and 25 MiB cap for client-parsed previews', () => {
        expect(getMaxPreviewBytes('manual.pdf', 'application/pdf')).toBe(MAX_PDF_PREVIEW_BYTES);
        expect(getMaxPreviewBytes('README.md', 'text/markdown')).toBe(MAX_CLIENT_PARSE_BYTES);
        expect(getMaxPreviewBytes('data.xlsx', 'application/octet-stream')).toBe(MAX_CLIENT_PARSE_BYTES);
    });
});

describe('readResponseBounded (streaming size-capped preview reader)', () => {
    it('cancels chunked ReadableStream early and throws PREVIEW_TOO_LARGE when total exceeds maxBytes without Content-Length', async () => {
        const cancelSpy = vi.fn();
        let pulls = 0;
        const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
                pulls += 1;
                // Emit 40-byte chunks indefinitely (no Content-Length header)
                controller.enqueue(new Uint8Array(40).fill(pulls));
            },
            cancel() {
                cancelSpy();
            },
        });

        const resp = new Response(stream);
        expect(resp.headers.get('content-length')).toBeNull();

        await expect(readResponseBounded(resp, 100)).rejects.toThrow('PREVIEW_TOO_LARGE');
        expect(cancelSpy).toHaveBeenCalledTimes(1);
        // Should stop as soon as total reaches 120 (> 100) — never reading unbounded chunks
        expect(pulls).toBeLessThanOrEqual(4);
    });

    it('assembles multi-chunk, exact-limit, single-chunk sliced, and empty ReadableStreams byte-identically', async () => {
        // Multi-chunk stream hitting exact maxBytes boundary (100 bytes)
        const expected = new Uint8Array(100);
        for (let i = 0; i < expected.length; i++) {
            expected[i] = (i * 31) & 0xff;
        }
        const multiChunkStream = new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(expected.subarray(0, 17));
                controller.enqueue(new Uint8Array(0));
                controller.enqueue(expected.subarray(17, 63));
                controller.enqueue(expected.subarray(63, 100));
                controller.close();
            },
        });
        const assembled = await readResponseBounded(new Response(multiChunkStream), 100);
        expect(new Uint8Array(assembled)).toEqual(expected);

        // Single-chunk subarray view inside a larger backing ArrayBuffer must NOT leak extra bytes
        const largerBacking = new Uint8Array(64).fill(0xee);
        largerBacking.set([1, 2, 3, 4, 5], 10);
        const slicedStream = new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(largerBacking.subarray(10, 15));
                controller.close();
            },
        });
        const slicedBuf = await readResponseBounded(new Response(slicedStream), 10);
        expect(Array.from(new Uint8Array(slicedBuf))).toEqual([1, 2, 3, 4, 5]);

        // Empty stream returns 0-byte ArrayBuffer
        const emptyStream = new ReadableStream<Uint8Array>({
            start(controller) {
                controller.close();
            },
        });
        const emptyBuf = await readResponseBounded(new Response(emptyStream), 10);
        expect(emptyBuf.byteLength).toBe(0);
    });

    it('rejects upfront when Content-Length exceeds maxBytes and cancels body without reading', async () => {
        const pullSpy = vi.fn();
        const cancelSpy = vi.fn();
        const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
                pullSpy();
                controller.enqueue(new Uint8Array(16));
            },
            cancel() {
                cancelSpy();
            },
        });

        const resp = new Response(stream, {
            headers: { 'Content-Length': '5000' },
        });

        await expect(readResponseBounded(resp, 1024)).rejects.toThrow('PREVIEW_TOO_LARGE');
        expect(cancelSpy).toHaveBeenCalledTimes(1);
        expect(pullSpy).not.toHaveBeenCalled();
    });

    it('falls back to resp.arrayBuffer() + cap check when resp.body is absent', async () => {
        const smallBytes = new Uint8Array([9, 8, 7]);
        const smallMock = {
            headers: new Headers(),
            body: null,
            arrayBuffer: async () => smallBytes.buffer,
        } as unknown as Response;
        const res = await readResponseBounded(smallMock, 3);
        expect(Array.from(new Uint8Array(res))).toEqual([9, 8, 7]);

        const bigBytes = new Uint8Array(16);
        const bigMock = {
            headers: new Headers(),
            body: null,
            arrayBuffer: async () => bigBytes.buffer,
        } as unknown as Response;
        await expect(readResponseBounded(bigMock, 10)).rejects.toThrow('PREVIEW_TOO_LARGE');
    });

    it('cancels stream and rejects with AbortError when AbortSignal fires', async () => {
        const ac = new AbortController();
        const cancelSpy = vi.fn();
        let pullCount = 0;

        const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
                pullCount += 1;
                if (pullCount === 1) {
                    controller.enqueue(new Uint8Array([1, 2, 3]));
                    queueMicrotask(() => ac.abort());
                }
                // Second pull stays pending until canceled by abort listener
            },
            cancel() {
                cancelSpy();
            },
        });

        await expect(readResponseBounded(new Response(stream), 1024, ac.signal)).rejects.toMatchObject({
            name: 'AbortError',
        });
        expect(cancelSpy).toHaveBeenCalledTimes(1);
    });
});

