import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import DownloadPage from '../DownloadPage';
import api from '../../../api/axios';
import { shareService, type PublicShareInfo } from '../../../services/shareService';
import { wasmCrypto } from '../../../utils/wasmCrypto';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

vi.mock('../../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../../utils/wasmCrypto', () => ({
  wasmCrypto: {
    decryptZKFile: vi.fn(),
  },
}));

vi.mock('pdfjs-dist', () => ({
  GlobalWorkerOptions: { workerSrc: '' },
  getDocument: vi.fn(() => ({
    promise: Promise.resolve({
      numPages: 2,
      getPage: vi.fn().mockResolvedValue({
        getViewport: ({ scale }: { scale: number }) => ({
          width: 400 * scale,
          height: 600 * scale,
        }),
        render: () => ({
          promise: Promise.resolve(),
          cancel: vi.fn(),
        }),
      }),
    }),
    destroy: vi.fn().mockResolvedValue(undefined),
  })),
}));

function renderDownloadRoute(token = 'share-tok-1') {
  return render(
    <MemoryRouter initialEntries={[`/share/${token}`]}>
      <Routes>
        <Route path="/share/:token" element={<DownloadPage />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('DownloadPage burn-after-read completion safety, ZK PdfViewer & unmount cleanup', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      {} as unknown as CanvasRenderingContext2D
    );
    vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:mock-download');
    vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    window.history.replaceState(null, '', '/');
  });

  it('only marks a burn-after-read share as burned after download succeeds (not on HTTP failure)', async () => {
    const user = userEvent.setup();
    const burnShare: PublicShareInfo = {
      token: 'burn-1',
      share_type: 'file',
      name: 'secret-note.txt',
      size: 64,
      has_password: false,
      locked: false,
      allow_preview: false,
      burn_after_read: true,
      file: {
        id: 'f-burn',
        filename: 'secret-note.txt',
        original_name: 'secret-note.txt',
        size: 64,
        mime_type: 'text/plain',
      },
    };
    vi.spyOn(shareService, 'getPublicShare').mockResolvedValue(burnShare);

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        blob: async () => new Blob(['secret payload'], { type: 'text/plain' }),
      } as Response);

    renderDownloadRoute('burn-1');

    const downloadBtn = await screen.findByRole('button', { name: /Download & Burn Link/i });

    // First click fails with HTTP 500 -> link MUST NOT be prematurely marked burned
    await user.click(downloadBtn);
    expect(await screen.findByText(/Download failed \(HTTP 500\)/i)).toBeInTheDocument();
    expect(screen.queryByText(/Self-Destructed/i)).not.toBeInTheDocument();

    // Retry succeeds -> link is marked burned only after blob download completes
    await user.click(screen.getByRole('button', { name: /Download & Burn Link/i }));
    expect(
      await screen.findByRole('heading', { name: /Downloaded — this link has now self-destructed/i })
    ).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy.mock.calls[0][1]).toEqual(
      expect.objectContaining({ credentials: 'include' })
    );
  });

  it('renders decrypted Zero-Knowledge PDF shares with lazy PdfViewer (zero sandboxed iframe) and passes axe', async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, '', '/#key=zk-secret-key-b64');

    const zkShare: PublicShareInfo = {
      token: 'zk-pdf-1',
      share_type: 'file',
      name: 'contract.pdf',
      size: 128,
      has_password: false,
      locked: false,
      allow_preview: true,
      burn_after_read: false,
      is_zk: true,
      zk_object_key: 'u1/zk-obj',
      file: {
        id: 'f-zk-pdf',
        filename: 'contract.pdf',
        original_name: 'contract.pdf',
        size: 128,
        mime_type: 'application/pdf',
      },
    };
    vi.spyOn(shareService, 'getPublicShare').mockResolvedValue(zkShare);
    vi.spyOn(api, 'get').mockResolvedValue({
      data: new Uint8Array([9, 8, 7, 6]).buffer,
      headers: {},
    });
    vi.mocked(wasmCrypto.decryptZKFile).mockResolvedValue({
      plaintext: new TextEncoder().encode('%PDF-1.7\n1 0 obj\n%%EOF'),
      sha256: 'b'.repeat(64),
    });

    const { container } = renderDownloadRoute('zk-pdf-1');

    const previewBtn = await screen.findByRole('button', { name: /Decrypt & Preview/i });
    // Hash key should have been scrubbed from window.location.hash
    expect(window.location.hash).toBe('');

    await user.click(previewBtn);

    expect(
      await screen.findByRole('region', { name: /PDF preview: contract\.pdf/i })
    ).toBeInTheDocument();
    expect(await screen.findByText('Page 1 / 2')).toBeInTheDocument();
    expect(container.querySelector('iframe')).toBeNull();
    expect(wasmCrypto.decryptZKFile).toHaveBeenCalledWith(
      expect.any(Uint8Array),
      'zk-secret-key-b64',
      'u1/zk-obj',
      { transferInput: true }
    );

    await expectNoAxeViolations(container);
  });

  it('aborts in-flight burn-after-read download on unmount', async () => {
    const user = userEvent.setup();
    const burnShare: PublicShareInfo = {
      token: 'burn-abort',
      share_type: 'file',
      name: 'pending.bin',
      size: 64,
      has_password: false,
      locked: false,
      allow_preview: false,
      burn_after_read: true,
      file: {
        id: 'f-burn-abort',
        filename: 'pending.bin',
        original_name: 'pending.bin',
        size: 64,
        mime_type: 'application/octet-stream',
      },
    };
    vi.spyOn(shareService, 'getPublicShare').mockResolvedValue(burnShare);

    let capturedSignal: AbortSignal | undefined;
    vi.spyOn(globalThis, 'fetch').mockImplementation((_url, init) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise(() => {});
    });

    const { unmount } = renderDownloadRoute('burn-abort');
    await user.click(await screen.findByRole('button', { name: /Download & Burn Link/i }));

    await waitFor(() => {
      expect(capturedSignal).toBeDefined();
    });
    expect(capturedSignal?.aborted).toBe(false);

    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('aborts in-flight public share metadata load on unmount', async () => {
    let capturedSignal: AbortSignal | undefined;
    vi.spyOn(shareService, 'getPublicShare').mockImplementation((_token, signal) => {
      capturedSignal = signal;
      return new Promise(() => {});
    });

    const { unmount } = renderDownloadRoute('slow-share');

    await waitFor(() => {
      expect(capturedSignal).toBeDefined();
    });
    expect(capturedSignal?.aborted).toBe(false);

    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('announces unlockError and zkError with role="alert"', async () => {
    const user = userEvent.setup();
    vi.spyOn(shareService, 'getPublicShare').mockResolvedValueOnce({
      token: 'locked-1',
      share_type: 'file',
      name: 'locked.pdf',
      size: 64,
      has_password: true,
      locked: true,
      allow_preview: false,
      burn_after_read: false,
    });
    vi.spyOn(shareService, 'unlockShare').mockRejectedValueOnce({
      response: { data: { error: 'Incorrect share password' } },
    });

    const { unmount } = renderDownloadRoute('locked-1');
    await user.type(await screen.findByLabelText('Share password'), 'wrong-pass');
    await user.click(screen.getByRole('button', { name: 'Unlock' }));

    const unlockAlert = await screen.findByRole('alert');
    expect(unlockAlert).toHaveTextContent('Incorrect share password');
    unmount();

    // Now verify zkError uses role="alert"
    window.history.replaceState(null, '', '/#key=bad-key');
    vi.spyOn(shareService, 'getPublicShare').mockResolvedValueOnce({
      token: 'zk-err-1',
      share_type: 'file',
      name: 'secret.txt',
      size: 64,
      has_password: false,
      locked: false,
      allow_preview: true,
      burn_after_read: false,
      is_zk: true,
      zk_object_key: 'u1/obj',
      file: {
        id: 'f-zk',
        filename: 'secret.txt',
        original_name: 'secret.txt',
        size: 64,
        mime_type: 'text/plain',
      },
    });
    vi.spyOn(api, 'get').mockResolvedValueOnce({
      data: new Uint8Array([1, 2, 3]).buffer,
      headers: {},
    });
    vi.mocked(wasmCrypto.decryptZKFile).mockRejectedValueOnce(new Error('Authentication tag mismatch'));

    renderDownloadRoute('zk-err-1');
    await user.click(await screen.findByRole('button', { name: /Decrypt & Download/i }));

    const zkAlert = await screen.findByRole('alert');
    expect(zkAlert).toHaveTextContent('Authentication tag mismatch');
  });

  it('displays insecure-context WASM SRI warning banner with role="alert" on Zero-Knowledge shares over non-HTTPS', async () => {
    const originalSecureContext = window.isSecureContext;
    Object.defineProperty(window, 'isSecureContext', {
      value: false,
      configurable: true,
    });

    try {
      window.history.replaceState(null, '', '/#key=zk-insecure-key');
      vi.spyOn(shareService, 'getPublicShare').mockResolvedValueOnce({
        token: 'zk-http-1',
        share_type: 'file',
        name: 'secret.txt',
        size: 64,
        has_password: false,
        locked: false,
        allow_preview: true,
        burn_after_read: false,
        is_zk: true,
        zk_object_key: 'u1/zk-http',
        file: {
          id: 'f-zk-http',
          filename: 'secret.txt',
          original_name: 'secret.txt',
          size: 64,
          mime_type: 'text/plain',
        },
      });

      const { container } = renderDownloadRoute('zk-http-1');

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(/Insecure HTTP connection detected/i);
      expect(alert).toHaveTextContent(/SubtleCrypto/i);
      await expectNoAxeViolations(container);
    } finally {
      Object.defineProperty(window, 'isSecureContext', {
        value: originalSecureContext,
        configurable: true,
      });
    }
  });
});
