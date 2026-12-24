import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ShareModal from '../ShareModal';
import api from '../../../api/axios';
import { shareService } from '../../../services/shareService';
import { wasmCrypto } from '../../../utils/wasmCrypto';
import type { FileMetadata } from '../../../types/file';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockAddToast = vi.fn();

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../contexts/useAuth', () => ({
  useAuth: () => ({
    user: {
      id: 7,
      username: 'alice',
      email: 'alice@example.com',
      role: 'user',
      is_active: true,
      storage_limit: 1024 * 1024 * 1024,
      totp_enabled: false,
      created_at: '2026-01-01T00:00:00Z',
    },
    loading: false,
  }),
}));

vi.mock('../../../utils/wasmCrypto', () => ({
  wasmCrypto: {
    encryptZKFile: vi.fn(),
  },
}));

function makeFile(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id: 'file-share-1',
    filename: 'design-spec.pdf',
    original_name: 'design-spec.pdf',
    size: 4096,
    mime_type: 'application/pdf',
    sha256: 'a'.repeat(64),
    virtual_path: '/Specs/',
    folder_name: 'Specs',
    is_e2ee: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-02T00:00:00Z',
    ...overrides,
  };
}

describe('ShareModal Zero-Knowledge insecure-context alert, local-file ZK share, toggle switches & axe', () => {
  beforeEach(() => {
    mockAddToast.mockReset();
    vi.mocked(wasmCrypto.encryptZKFile).mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('surfaces insecure-context role="alert" banner when Zero-Knowledge is enabled over HTTP, shows honest inline note, keeps toggles keyboard-accessible, and passes axe', async () => {
    const user = userEvent.setup();
    const originalSecureContext = window.isSecureContext;
    Object.defineProperty(window, 'isSecureContext', {
      value: false,
      configurable: true,
    });

    try {
      const { container } = render(
        <main>
          <ShareModal isOpen={true} onClose={vi.fn()} file={makeFile()} />
        </main>
      );

      expect(screen.getByRole('dialog', { name: /Share “design-spec\.pdf”/i })).toBeInTheDocument();

      // Alert only appears once Zero-Knowledge browser encryption is toggled on
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      const zkToggle = screen.getByRole('checkbox', { name: /Zero-Knowledge Link/i });
      zkToggle.focus();
      expect(zkToggle).toHaveFocus();

      await user.click(zkToggle);
      expect(zkToggle).toBeChecked();

      // Honest inline note clarifies re-encrypting server file vs picking local file
      expect(screen.getByRole('note')).toHaveTextContent(
        /Re-encrypts an existing server-stored file for link-only access; for true zero-server-plaintext sharing, pick a local file below\./i
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(/Insecure HTTP connection detected/i);
      expect(alert).toHaveTextContent(/SubtleCrypto/i);

      await expectNoAxeViolations(container);

      // Toggling Burn after read sets download limit to 1 and stays keyboard accessible
      const burnToggle = screen.getByRole('checkbox', { name: /Burn after read/i });
      await user.click(burnToggle);
      expect(burnToggle).toBeChecked();
      expect(screen.getByLabelText('Download Limit (optional)')).toHaveValue(1);

      await expectNoAxeViolations(container);
    } finally {
      Object.defineProperty(window, 'isSecureContext', {
        value: originalSecureContext,
        configurable: true,
      });
    }
  });

  it('creates a standard share link, reveals QR result, and passes axe', async () => {
    const user = userEvent.setup();
    vi.spyOn(shareService, 'createShare').mockResolvedValueOnce({
      id: 101,
      user_id: 7,
      token: 'tok-abc123',
      share_type: 'file',
      file_id: 'file-share-1',
      name: 'design-spec.pdf',
      has_password: false,
      allow_preview: true,
      burn_after_read: false,
      downloads: 0,
      created_at: '2026-12-14T19:00:00Z',
      updated_at: '2026-12-14T19:00:00Z',
    });

    const { container } = render(
      <main>
        <ShareModal isOpen={true} onClose={vi.fn()} file={makeFile()} />
      </main>
    );

    await user.click(screen.getByRole('button', { name: 'Create Link' }));

    await waitFor(() => {
      expect(screen.getByLabelText('Share link URL')).toHaveValue(
        `${window.location.origin}/share/tok-abc123`
      );
    });
    expect(mockAddToast).toHaveBeenCalledWith('Share link created', 'success');

    await expectNoAxeViolations(container);
  });

  it('encrypts a fresh local file (<= 100 MiB) directly via WASM and uploads only ciphertext to POST /api/shares/zk without fetching server file', async () => {
    const user = userEvent.setup();
    const apiGetSpy = vi.spyOn(api, 'get');
    const onCreated = vi.fn();

    vi.mocked(wasmCrypto.encryptZKFile).mockResolvedValueOnce({
      ciphertext: new Uint8Array([9, 8, 7, 6]),
      keyB64: 'fresh-local-key-b64',
      plaintextSha256: 'd'.repeat(64),
      encryptedSize: 4,
    });

    const createZkSpy = vi.spyOn(shareService, 'createZKShare').mockResolvedValueOnce({
      id: 202,
      user_id: 7,
      token: 'zk-local-tok',
      share_type: 'file',
      is_zk: true,
      zk_file_name: 'tax-return.pdf',
      name: 'tax-return.pdf',
      has_password: false,
      allow_preview: true,
      burn_after_read: false,
      downloads: 0,
      created_at: '2026-12-24T17:00:00Z',
      updated_at: '2026-12-24T17:00:00Z',
    });

    const { container } = render(
      <main>
        <ShareModal isOpen={true} onClose={vi.fn()} initialLocalZK={true} onCreated={onCreated} />
      </main>
    );

    expect(
      screen.getByRole('dialog', { name: /New ZK Share \(Local File\)/i })
    ).toBeInTheDocument();

    const submitBtn = screen.getByRole('button', { name: 'Encrypt & Create Link' });
    expect(submitBtn).toBeDisabled();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();

    // Oversized (> 100 MiB) local file is rejected immediately with role="alert"
    const oversized = new File(['x'], 'huge.bin', { type: 'application/octet-stream' });
    Object.defineProperty(oversized, 'size', { value: 105 * 1024 * 1024 });
    fireEvent.change(fileInput!, { target: { files: [oversized] } });

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /exceeds the 100 MiB browser WASM encryption limit/i
    );
    expect(submitBtn).toBeDisabled();

    // Valid <= 100 MiB local file enables submission and encrypts locally
    const localFile = new File(['top-secret-plaintext'], 'tax-return.pdf', {
      type: 'application/pdf',
    });
    fireEvent.change(fileInput!, { target: { files: [localFile] } });

    expect(await screen.findByText('tax-return.pdf')).toBeInTheDocument();
    expect(submitBtn).toBeEnabled();

    await expectNoAxeViolations(container);

    await user.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByLabelText('Share link URL')).toHaveValue(
        `${window.location.origin}/share/zk-local-tok#key=fresh-local-key-b64`
      );
    });

    expect(apiGetSpy).not.toHaveBeenCalled();
    expect(wasmCrypto.encryptZKFile).toHaveBeenCalledTimes(1);
    expect(createZkSpy).toHaveBeenCalledTimes(1);
    expect(createZkSpy.mock.calls[0][1]).toEqual(
      expect.objectContaining({
        original_name: 'tax-return.pdf',
        mime_type: 'application/pdf',
        size: localFile.size,
      })
    );
    expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ token: 'zk-local-tok' }));
  });

  it('lets a user switch from server-file re-encryption to a fresh local file directly inside ShareModal', async () => {
    const user = userEvent.setup();
    const apiGetSpy = vi.spyOn(api, 'get');

    vi.mocked(wasmCrypto.encryptZKFile).mockResolvedValueOnce({
      ciphertext: new Uint8Array([4, 3, 2, 1]),
      keyB64: 'override-local-key',
      plaintextSha256: 'e'.repeat(64),
      encryptedSize: 4,
    });
    const createZkSpy = vi.spyOn(shareService, 'createZKShare').mockResolvedValueOnce({
      id: 203,
      user_id: 7,
      token: 'zk-override-tok',
      share_type: 'file',
      is_zk: true,
      zk_file_name: 'fresh-disk.txt',
      name: 'fresh-disk.txt',
      has_password: false,
      allow_preview: true,
      burn_after_read: false,
      downloads: 0,
      created_at: '2026-12-24T17:00:00Z',
      updated_at: '2026-12-24T17:00:00Z',
    });

    const { container } = render(
      <main>
        <ShareModal isOpen={true} onClose={vi.fn()} file={makeFile()} />
      </main>
    );

    await user.click(screen.getByRole('checkbox', { name: /Zero-Knowledge Link/i }));
    expect(screen.getByRole('note')).toHaveTextContent(
      /Re-encrypts an existing server-stored file for link-only access; for true zero-server-plaintext sharing, pick a local file below\./i
    );

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]')!;
    const diskFile = new File(['disk-only-secret'], 'fresh-disk.txt', { type: 'text/plain' });
    fireEvent.change(fileInput, { target: { files: [diskFile] } });

    // Once a local file is selected, the server-file re-encrypt warning disappears and "Use server file" appears
    expect(screen.queryByRole('note')).not.toBeInTheDocument();
    expect(screen.getByText('fresh-disk.txt')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Use server file' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Encrypt & Create Link' }));

    await waitFor(() => {
      expect(screen.getByLabelText('Share link URL')).toHaveValue(
        `${window.location.origin}/share/zk-override-tok#key=override-local-key`
      );
    });
    expect(apiGetSpy).not.toHaveBeenCalled();
    expect(createZkSpy).toHaveBeenCalledWith(
      expect.any(Blob),
      expect.objectContaining({ original_name: 'fresh-disk.txt', size: diskFile.size }),
      expect.any(AbortSignal)
    );
  });
});
