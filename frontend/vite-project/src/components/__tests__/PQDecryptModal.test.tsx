import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import PQDecryptModal from '../../elements/pqDecryptModal/PQDecryptModal';
import { ToastProvider } from '../../contexts/toastContext';
import api from '../../api/axios';
import { wasmCrypto } from '../../utils/wasmCrypto';
import type { FileMetadata } from '../../types/file';

function makeE2eeFile(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id: 'file-e2ee-1',
    filename: 'stored-1',
    original_name: "client's report.pdf.0x40enc",
    virtual_path: '/Vault/',
    folder_name: 'Vault',
    mime_type: 'application/octet-stream',
    size: 2048,
    sha256: 'a'.repeat(64),
    is_starred: false,
    is_e2ee: true,
    pq_key_fingerprint: 'fp-1234567890',
    object_key: 'u1/obj-42',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

describe('PQDecryptModal component tests', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders dialog semantics and generates a valid 2-arg POSIX-quoted 0x40 decrypt command for >100 MiB files', () => {
    const largeFile = makeE2eeFile({ size: 150 * 1024 * 1024 });

    render(
      <ToastProvider>
        <PQDecryptModal file={largeFile} onClose={vi.fn()} />
      </ToastProvider>
    );

    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');

    const expectedCmd =
      "0x40 decrypt --key 'recovery-kit.txt' --object-key 'u1/obj-42' 'client'\\''s report.pdf.0x40enc' 'client'\\''s report.pdf'";
    expect(screen.getByText(expectedCmd)).toBeInTheDocument();
  });

  it('enforces the 64 KiB recovery key file size cap', async () => {
    const file = makeE2eeFile();

    const { container } = render(
      <ToastProvider>
        <PQDecryptModal file={file} onClose={vi.fn()} />
      </ToastProvider>
    );

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).not.toBeNull();

    const oversizedBytes = new Uint8Array(65 * 1024);
    const oversizedKeyFile = new File([oversizedBytes], 'huge.txt', { type: 'text/plain' });

    fireEvent.change(fileInput, { target: { files: [oversizedKeyFile] } });

    expect(
      await screen.findByText(/Recovery key file exceeds the 64 KiB size limit/i)
    ).toBeInTheDocument();
  });

  it('blocks Escape while decrypting and aborts in-flight fetch without leaking blob URL on unmount', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const file = makeE2eeFile();

    let capturedSignal: AbortSignal | undefined;
    let resolveDownload!: (value: unknown) => void;
    const downloadPromise = new Promise((resolve) => {
      resolveDownload = resolve;
    });

    vi.spyOn(api, 'get').mockImplementation((_url, config) => {
      capturedSignal = config?.signal as AbortSignal | undefined;
      return downloadPromise;
    });
    const decryptSpy = vi.spyOn(wasmCrypto, 'decryptPQFile');
    const createObjectUrlSpy = vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:mock');

    const { unmount } = render(
      <ToastProvider>
        <PQDecryptModal file={file} onClose={onClose} />
      </ToastProvider>
    );

    const keyInput = screen.getByLabelText(/Offline Private Key/i);
    await user.type(keyInput, '0x40_pqsec_testkey123456');

    const decryptBtn = screen.getByRole('button', { name: /Decrypt in browser/i });
    await user.click(decryptBtn);

    await waitFor(() => {
      expect(capturedSignal).toBeDefined();
    });
    expect(capturedSignal?.aborted).toBe(false);

    // Pressing Escape mid-decrypt must NOT close the modal
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    // Unmounting mid-decrypt MUST abort the AbortController and never create a blob URL
    unmount();
    expect(capturedSignal?.aborted).toBe(true);

    resolveDownload({ data: new ArrayBuffer(16), headers: {} });
    await Promise.resolve();
    await Promise.resolve();

    expect(decryptSpy).not.toHaveBeenCalled();
    expect(createObjectUrlSpy).not.toHaveBeenCalled();
  });

  it('shows an insecure-context warning banner when window.isSecureContext is false', () => {
    const originalSecureContext = window.isSecureContext;
    Object.defineProperty(window, 'isSecureContext', {
      value: false,
      configurable: true,
      writable: true,
    });

    try {
      render(
        <ToastProvider>
          <PQDecryptModal file={makeE2eeFile()} onClose={vi.fn()} />
        </ToastProvider>
      );

      const warning = screen.getByRole('alert');
      expect(warning).toHaveTextContent(/Insecure HTTP connection detected/i);
      expect(warning).toHaveTextContent(/SHA-384 integrity verification/i);
    } finally {
      Object.defineProperty(window, 'isSecureContext', {
        value: originalSecureContext,
        configurable: true,
        writable: true,
      });
    }
  });

  it('allows previewing and saving an AEAD-authenticated file with an amber warning when uploader-asserted SHA-256 mismatches', async () => {
    const user = userEvent.setup();
    const file = makeE2eeFile({
      original_name: 'anonymous-drop.txt.0x40enc',
      mime_type: 'text/plain',
      sha256: 'a'.repeat(64),
    });

    vi.spyOn(api, 'get').mockResolvedValue({
      data: new Uint8Array([1, 2, 3, 4]).buffer,
      headers: {},
    });
    vi.spyOn(wasmCrypto, 'decryptPQFile').mockResolvedValue({
      plaintext: new TextEncoder().encode('Verified AEAD drop payload'),
      sha256: 'f'.repeat(64),
    });
    vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:mock-decrypted');
    vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(
      <ToastProvider>
        <PQDecryptModal file={file} onClose={vi.fn()} />
      </ToastProvider>
    );

    const keyInput = screen.getByLabelText(/Offline Private Key/i);
    await user.type(keyInput, '0x40_pqsec_validkey123');
    await user.click(screen.getByRole('button', { name: /Decrypt in browser/i }));

    // Decrypted preview renders and Save button is enabled despite SHA-256 mismatch
    expect(await screen.findByText('Verified AEAD drop payload')).toBeInTheDocument();
    expect(screen.getByText(/Decrypted locally · AES-GCM authenticated/i)).toBeInTheDocument();

    const mismatchWarning = screen.getByRole('alert');
    expect(mismatchWarning).toHaveTextContent(
      /AEAD integrity verified, but the uploader-asserted SHA-256 does not match the decrypted bytes\./i
    );

    const saveBtn = screen.getByRole('button', { name: /Save decrypted file/i });
    expect(saveBtn).toBeEnabled();
    await user.click(saveBtn);
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
  });
});
