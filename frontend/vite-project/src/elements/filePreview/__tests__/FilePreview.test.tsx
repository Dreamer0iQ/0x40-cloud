import '@testing-library/jest-dom/vitest';
import { useState } from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FilePreview from '../filePreview';
import { ConfirmProvider } from '../../../contexts/confirmContext';
import { fileService } from '../../../services/fileService';
import type { FileMetadata } from '../../../types/file';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockAddToast = vi.fn();

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getStreamUrl: (id: string) => `/api/files/${id}/stream`,
    downloadFile: vi.fn(),
    updateFileContent: vi.fn().mockResolvedValue({ size: 20 }),
    formatFileSize: (bytes: number) => `${bytes} B`,
  },
}));

const mockPdfDestroy = vi.fn().mockResolvedValue(undefined);
const mockPdfRenderCancel = vi.fn();

vi.mock('pdfjs-dist', () => ({
  GlobalWorkerOptions: { workerSrc: '' },
  getDocument: vi.fn(() => ({
    promise: Promise.resolve({
      numPages: 3,
      getPage: vi.fn().mockResolvedValue({
        getViewport: ({ scale }: { scale: number }) => ({
          width: 400 * scale,
          height: 600 * scale,
        }),
        render: () => ({
          promise: Promise.resolve(),
          cancel: mockPdfRenderCancel,
        }),
      }),
    }),
    destroy: mockPdfDestroy,
  })),
}));

vi.mock('docx-preview', () => ({
  renderAsync: vi.fn(async (_blob: Blob, bodyEl: HTMLElement, styleEl: HTMLElement) => {
    bodyEl.innerHTML =
      '<p>Quarterly Summary <a href="https://example.com" target="_blank">Link</a><script>alert(1)</script></p>';
    styleEl.innerHTML = '<style>.docx-wrapper p { color: #111; }</style>';
  }),
}));

function makeFile(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id: 'file-1',
    filename: 'notes.txt',
    original_name: 'notes.txt',
    size: 32,
    mime_type: 'text/plain',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    virtual_path: '/',
    folder_name: '',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function buildMinimalZip(): ArrayBuffer {
  const filename = new TextEncoder().encode('word/document.xml');
  const localHeaderLen = 30 + filename.length;
  const cdOffset = localHeaderLen;
  const cdLen = 46 + filename.length;
  const totalLen = localHeaderLen + cdLen + 22;

  const buf = new ArrayBuffer(totalLen);
  const view = new DataView(buf);
  const bytes = new Uint8Array(buf);

  view.setUint32(0, 0x04034b50, true);
  view.setUint16(26, filename.length, true);
  bytes.set(filename, 30);

  view.setUint32(cdOffset, 0x02014b50, true);
  view.setUint32(cdOffset + 24, 128, true);
  view.setUint16(cdOffset + 28, filename.length, true);
  bytes.set(filename, cdOffset + 46);

  const eocdOffset = cdOffset + cdLen;
  view.setUint32(eocdOffset, 0x06054b50, true);
  view.setUint16(eocdOffset + 10, 1, true);
  view.setUint32(eocdOffset + 12, cdLen, true);
  view.setUint32(eocdOffset + 16, cdOffset, true);

  return buf;
}

function PreviewHarness({ files }: { files: FileMetadata[] }) {
  const [active, setActive] = useState<FileMetadata | null>(null);
  return (
    <main>
      <button type="button" onClick={() => setActive(files[0])}>
        Open Preview
      </button>
      {active && (
        <FilePreview
          file={active}
          files={files}
          onNavigate={setActive}
          onClose={() => setActive(null)}
        />
      )}
    </main>
  );
}

describe('FilePreview Edit focus retention, lazy PdfViewer, DOCX allow-popups sandbox & axe', () => {
  beforeEach(() => {
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      {} as unknown as CanvasRenderingContext2D
    );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('preserves focus inside editor when Edit mode toggles, keeps focus across prev/next navigation, and passes axe', async () => {
    const user = userEvent.setup();
    const file1 = makeFile({ id: 't1', original_name: 'first.txt' });
    const file2 = makeFile({ id: 't2', original_name: 'second.txt' });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const body = url.includes('t2') ? 'Second file content' : 'First file content';
      const bytes = new TextEncoder().encode(body);
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-length': String(bytes.byteLength) }),
        arrayBuffer: async () => bytes.buffer,
      } as Response;
    });

    const { container } = render(<PreviewHarness files={[file1, file2]} />);

    const opener = screen.getByRole('button', { name: 'Open Preview' });
    await user.click(opener);

    expect(await screen.findByText('First file content')).toBeInTheDocument();

    // Navigate Next -> focus must stay inside the dialog (not restored to opener)
    const nextBtn = screen.getByRole('button', { name: 'Next file' });
    await user.click(nextBtn);
    expect(await screen.findByText('Second file content')).toBeInTheDocument();
    expect(opener).not.toHaveFocus();

    // Enter Edit mode -> textarea gets focus and toggling autoFocus must NOT steal focus back to opener
    const editBtn = screen.getByRole('button', { name: 'Edit' });
    await user.click(editBtn);

    const editor = await screen.findByRole('textbox', { name: /Edit second\.txt/i });
    await waitFor(() => {
      expect(editor).toHaveFocus();
    });
    expect(opener).not.toHaveFocus();

    await expectNoAxeViolations(container);

    // Escape in Edit mode cancels editing without closing the dialog
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('textbox', { name: /Edit second\.txt/i })).not.toBeInTheDocument();
    });
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('renders valid %PDF- files through lazy PdfViewer (zero sandboxed iframe) and rejects spoofed PDFs', async () => {
    const pdfBytes = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n%%EOF');
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(pdfBytes.byteLength) }),
      arrayBuffer: async () => pdfBytes.buffer,
    } as Response);

    const pdfFile = makeFile({
      id: 'pdf-1',
      original_name: 'architecture.pdf',
      mime_type: 'application/pdf',
      size: pdfBytes.byteLength,
    });

    const { container, unmount } = render(
      <main>
        <FilePreview file={pdfFile} onClose={vi.fn()} />
      </main>
    );

    const region = await screen.findByRole('region', { name: /PDF preview: architecture\.pdf/i });
    expect(region).toBeInTheDocument();
    expect(await screen.findByText('Page 1 / 3')).toBeInTheDocument();
    expect(container.querySelector('iframe')).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    await expectNoAxeViolations(container);
    unmount();

    // Spoofed PDF without %PDF- magic bytes must be blocked safely
    const spoofBytes = new TextEncoder().encode('<html><script>alert(1)</script></html>');
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(spoofBytes.byteLength) }),
      arrayBuffer: async () => spoofBytes.buffer,
    } as Response);

    render(
      <main>
        <FilePreview
          file={makeFile({
            id: 'pdf-spoof',
            original_name: 'spoof.pdf',
            mime_type: 'application/pdf',
            size: spoofBytes.byteLength,
          })}
          onClose={vi.fn()}
        />
      </main>
    );

    expect(
      await screen.findByText(/File does not have a valid PDF signature \(%PDF-\)/i)
    ).toBeInTheDocument();
  });

  it('renders DOCX previews inside an iframe with sandbox="allow-popups allow-popups-to-escape-sandbox" and sanitized srcDoc', async () => {
    const zipBuf = buildMinimalZip();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(zipBuf.byteLength) }),
      arrayBuffer: async () => zipBuf,
    } as Response);

    const docxFile = makeFile({
      id: 'docx-1',
      original_name: 'report.docx',
      mime_type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      size: zipBuf.byteLength,
    });

    const { container } = render(
      <main>
        <FilePreview file={docxFile} onClose={vi.fn()} />
      </main>
    );

    const iframe = await waitFor(() => {
      const el = container.querySelector('iframe');
      expect(el).not.toBeNull();
      return el!;
    });

    expect(iframe).toHaveAttribute('sandbox', 'allow-popups allow-popups-to-escape-sandbox');
    const srcDoc = iframe.getAttribute('srcdoc') || '';
    expect(srcDoc).toContain('Quarterly Summary');
    expect(srcDoc).toContain("default-src 'none'");
    expect(srcDoc).not.toContain('<script>');

    await expectNoAxeViolations(container);
  });

  it('recovers cleanly from a single-page PdfViewer render error when navigating to Next page or changing zoom', async () => {
    const user = userEvent.setup();
    const pdfjs = await import('pdfjs-dist');

    let page1RenderAttempts = 0;
    const page2RenderSpy = vi.fn(() => ({
      promise: Promise.resolve(),
      cancel: mockPdfRenderCancel,
    }));

    vi.mocked(pdfjs.getDocument).mockReturnValueOnce({
      promise: Promise.resolve({
        numPages: 3,
        getPage: vi.fn(async (num: number) => {
          if (num === 1) {
            return {
              getViewport: ({ scale }: { scale: number }) => ({
                width: 400 * scale,
                height: 600 * scale,
              }),
              render: () => {
                page1RenderAttempts += 1;
                if (page1RenderAttempts === 1) {
                  return {
                    promise: Promise.reject(new Error('Corrupt font stream on page 1')),
                    cancel: mockPdfRenderCancel,
                  };
                }
                return {
                  promise: Promise.resolve(),
                  cancel: mockPdfRenderCancel,
                };
              },
            };
          }
          return {
            getViewport: ({ scale }: { scale: number }) => ({
              width: 400 * scale,
              height: 600 * scale,
            }),
            render: page2RenderSpy,
          };
        }),
      }),
      destroy: mockPdfDestroy,
    } as unknown as ReturnType<typeof pdfjs.getDocument>);

    const pdfBytes = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n%%EOF');
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(pdfBytes.byteLength) }),
      arrayBuffer: async () => pdfBytes.buffer,
    } as Response);

    const pdfFile = makeFile({
      id: 'pdf-recover',
      original_name: 'flaky.pdf',
      mime_type: 'application/pdf',
      size: pdfBytes.byteLength,
    });

    const { container } = render(
      <main>
        <FilePreview file={pdfFile} onClose={vi.fn()} />
      </main>
    );

    // Page 1 fails to render -> error alert shows while <canvas> remains mounted in hidden wrapper
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Unable to render this PDF page/i);
    const canvas = container.querySelector('canvas');
    expect(canvas).not.toBeNull();
    expect(canvas?.parentElement).toHaveAttribute('hidden');

    // Navigating to Next page clears the error and renders page 2 onto the same mounted <canvas>
    await user.click(screen.getByRole('button', { name: 'Next page' }));

    await waitFor(() => {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(page2RenderSpy).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByText('Page 2 / 3')).toBeInTheDocument();
    expect(container.querySelector('canvas')).toBe(canvas);
    expect(canvas?.parentElement).not.toHaveAttribute('hidden');

    // Zoom change also re-renders cleanly on the mounted canvas
    await user.click(screen.getByRole('button', { name: 'Zoom in' }));
    await waitFor(() => {
      expect(page2RenderSpy).toHaveBeenCalledTimes(2);
    });
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('disables Zoom controls, shows "PDF preview unavailable" when PDF load fails, and resets zoom to 100% when data changes', async () => {
    const user = userEvent.setup();
    const pdfjs = await import('pdfjs-dist');
    const { default: PdfViewer } = await import('../PdfViewer');
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const firstData = new TextEncoder().encode('%PDF-1.7\nfirst');
    const { rerender } = render(<PdfViewer data={firstData} title="first.pdf" />);

    expect(await screen.findByText('Page 1 / 3')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Zoom in' }));
    expect(screen.getByRole('button', { name: /Zoom 125%/i })).toBeInTheDocument();

    // Switching to a new PDF must reset zoom scale back to 100%
    const secondData = new TextEncoder().encode('%PDF-1.7\nsecond');
    rerender(<PdfViewer data={secondData} title="second.pdf" />);
    expect(await screen.findByRole('button', { name: /Zoom 100%/i })).toBeInTheDocument();

    // Load failure -> shows "PDF preview unavailable" and disables all Zoom/page controls
    vi.mocked(pdfjs.getDocument).mockReturnValueOnce({
      promise: Promise.reject(new Error('Malformed PDF header')),
      destroy: mockPdfDestroy,
    } as unknown as ReturnType<typeof pdfjs.getDocument>);

    const brokenData = new TextEncoder().encode('%PDF-1.7\nbroken');
    rerender(<PdfViewer data={brokenData} title="broken.pdf" />);

    expect(await screen.findByText('PDF preview unavailable')).toBeInTheDocument();
    expect(screen.queryByText('Loading…')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Zoom in' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Zoom out' })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Zoom 100%/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Previous page' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Next page' })).toBeDisabled();
  });

  it('ignores Escape/Arrow keys when a stacked dialog or menu sits above FilePreview and exposes aria-pressed on Markdown mode toggles', async () => {
    const user = userEvent.setup();
    const mdBytes = new TextEncoder().encode('# Architecture\n\nHello **world**');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(mdBytes.byteLength) }),
      arrayBuffer: async () => mdBytes.buffer,
    } as Response);

    const mdFile = makeFile({
      id: 'md-1',
      original_name: 'README.md',
      mime_type: 'text/markdown',
      size: mdBytes.byteLength,
    });
    const nextFile = makeFile({ id: 'md-2', original_name: 'CHANGELOG.md' });
    const onClose = vi.fn();
    const onNavigate = vi.fn();

    const { rerender } = render(
      <main>
        <FilePreview
          file={mdFile}
          files={[mdFile, nextFile]}
          onNavigate={onNavigate}
          onClose={onClose}
        />
        <div role="dialog" aria-modal="true" aria-label="Stacked Overlay">
          <button type="button">Stacked Action</button>
        </div>
      </main>
    );

    const renderedBtn = await screen.findByRole('button', { name: 'Rendered' });
    const rawBtn = screen.getByRole('button', { name: 'Raw' });
    expect(renderedBtn).toHaveAttribute('aria-pressed', 'true');
    expect(rawBtn).toHaveAttribute('aria-pressed', 'false');

    await user.click(rawBtn);
    expect(renderedBtn).toHaveAttribute('aria-pressed', 'false');
    expect(rawBtn).toHaveAttribute('aria-pressed', 'true');

    // Stacked dialog above FilePreview -> FilePreview must ignore Escape and ArrowRight
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'ArrowRight' });
    expect(onClose).not.toHaveBeenCalled();
    expect(onNavigate).not.toHaveBeenCalled();

    // Open menu -> FilePreview must also ignore Escape
    rerender(
      <main>
        <FilePreview
          file={mdFile}
          files={[mdFile, nextFile]}
          onNavigate={onNavigate}
          onClose={onClose}
        />
        <div role="menu" aria-label="Open menu">
          <button type="button" role="menuitem">
            Item
          </button>
        </div>
      </main>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
  });

  it('cancels unbounded chunked ReadableStream responses without Content-Length and displays size-limit alert', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const cancelSpy = vi.fn();
    let chunksPulled = 0;
    const chunkSize = 8 * 1024 * 1024; // 8 MiB per chunk -> exceeds 25 MiB cap on 4th chunk
    const reusableChunk = new Uint8Array(chunkSize);

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        controller.enqueue(reusableChunk);
      },
      cancel() {
        cancelSpy();
      },
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(), // deliberately omit Content-Length
      body: stream,
    } as unknown as Response);

    const bigTextFile = makeFile({
      id: 'chunked-overflow',
      original_name: 'streamed.log',
      mime_type: 'text/plain',
      size: 1024, // stale/lying metadata size smaller than actual chunked stream
    });

    render(
      <main>
        <FilePreview file={bigTextFile} onClose={vi.fn()} />
      </main>
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/File exceeds the in-browser preview limit/i);
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(chunksPulled).toBeLessThanOrEqual(5);
  });

  it('guards unsaved edits with confirmation on Cancel/Escape/Close and sends expected SHA256 (handling 412 conflict)', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('initial line', {
        status: 200,
        headers: { ETag: '"sha-etag-from-stream"' },
      })
    );
    const updateMock = vi
      .mocked(fileService.updateFileContent)
      .mockRejectedValueOnce({
        response: { status: 412, data: { error: 'Precondition Failed' } },
      })
      .mockResolvedValueOnce({ size: 22, sha256: 'sha-after-save' } as FileMetadata);

    const onClose = vi.fn();
    render(
      <ConfirmProvider>
        <main>
          <FilePreview file={makeFile({ id: 'edit-1', original_name: 'todo.txt' })} onClose={onClose} />
        </main>
      </ConfirmProvider>
    );

    await screen.findByText('initial line');
    await user.click(screen.getByRole('button', { name: 'Edit' }));

    const textarea = screen.getByRole('textbox', { name: /Edit todo\.txt/i });
    await user.clear(textarea);
    await user.type(textarea, 'edited locally');

    // Attempt Cancel -> confirmation appears; click Keep editing -> draft preserved
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(await screen.findByRole('alertdialog')).toHaveTextContent(/Discard unsaved changes\?/i);
    await user.click(screen.getByRole('button', { name: 'Keep editing' }));
    expect(screen.getByRole('textbox', { name: /Edit todo\.txt/i })).toHaveValue('edited locally');

    // Save -> sends ETag SHA256; 412 preserves draft and shows conflict toast
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(updateMock).toHaveBeenNthCalledWith(1, 'edit-1', 'edited locally', 'sha-etag-from-stream');
    });
    expect(mockAddToast).toHaveBeenCalledWith(
      expect.stringMatching(/modified elsewhere/i),
      'error'
    );
    expect(screen.getByRole('textbox', { name: /Edit todo\.txt/i })).toHaveValue('edited locally');

    // Retry Save succeeds
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    });

    // Dirty Escape -> Discard closes edit mode cleanly
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    const textarea2 = screen.getByRole('textbox', { name: /Edit todo\.txt/i });
    await user.type(textarea2, '!');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(await screen.findByRole('alertdialog')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Discard' }));
    await waitFor(() => {
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    });
    expect(onClose).not.toHaveBeenCalled();
  });
});
