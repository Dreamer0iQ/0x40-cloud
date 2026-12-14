import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import DropBoxPage from '../DropBoxPage';
import { dropboxService, type PublicDropBoxInfo } from '../../../services/dropboxService';
import { adminService } from '../../../services/adminService';
import { wasmCrypto } from '../../../utils/wasmCrypto';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

vi.mock('../../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../../services/adminService', () => ({
  adminService: {
    getPublicBranding: vi.fn().mockResolvedValue({ instance_name: '0x40 Cloud', instance_tagline: '' }),
  },
}));

vi.mock('../../../services/dropboxService', () => ({
  dropboxService: {
    getPublicDropBox: vi.fn(),
    unlockDropBox: vi.fn(),
    initPreEncryptedUpload: vi.fn(),
    uploadPreEncryptedToDropBox: vi.fn(),
    uploadToDropBox: vi.fn(),
  },
}));

vi.mock('../../../utils/wasmCrypto', () => ({
  wasmCrypto: {
    encryptPQFile: vi.fn(),
  },
}));

function makePqDropBox(overrides: Partial<PublicDropBoxInfo> = {}): PublicDropBoxInfo {
  return {
    token: 'drop-tok-1',
    title: 'Client Tax Intake',
    description: 'Send documents securely',
    has_password: false,
    locked: false,
    instance_name: '0x40 Cloud',
    is_pq_encrypted: true,
    pq_public_key: '0x40_pqpub_mockkey123',
    pq_fingerprint: 'fp-pq-987654',
    max_file_size: 500 * 1024 * 1024,
    max_total_size: 1024 * 1024 * 1024,
    remaining_bytes: 1024 * 1024 * 1024,
    max_files: 10,
    upload_count: 0,
    ...overrides,
  };
}

function makeSizedFile(name: string, sizeBytes: number, content = 'hello'): File {
  const file = new File([content], name, { type: 'application/octet-stream' });
  Object.defineProperty(file, 'size', { value: sizeBytes });
  return file;
}

function renderDropBoxRoute() {
  return render(
    <MemoryRouter initialEntries={['/drop/drop-tok-1']}>
      <Routes>
        <Route path="/drop/:token" element={<DropBoxPage />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('DropBoxPage >100 MiB PQ consent gate, client-side WASM E2EE, AbortController & axe', () => {
  beforeEach(() => {
    vi.mocked(adminService.getPublicBranding).mockResolvedValue({
      instance_name: '0x40 Cloud',
      instance_tagline: '',
    });
    vi.mocked(dropboxService.getPublicDropBox).mockResolvedValue(makePqDropBox());
    vi.mocked(dropboxService.initPreEncryptedUpload).mockResolvedValue({
      upload_token: 'up-tok-1',
      object_key: 'drop/obj-1',
      pq_public_key: '0x40_pqpub_mockkey123',
    });
    vi.mocked(dropboxService.uploadPreEncryptedToDropBox).mockResolvedValue({
      id: 'f-e2ee-1',
      receipt_id: 'rcpt-e2ee-1',
      original_name: 'small.txt',
      size: 5,
      mime_type: 'text/plain',
      created_at: '2026-01-01T00:00:00Z',
      is_pq_encrypted: true,
      pq_fingerprint: 'fp-pq-987654',
    });
    vi.mocked(dropboxService.uploadToDropBox).mockResolvedValue({
      id: 'f-large-1',
      receipt_id: 'rcpt-large-1',
      original_name: 'archive.tar',
      size: 120 * 1024 * 1024,
      mime_type: 'application/octet-stream',
      created_at: '2026-01-01T00:00:00Z',
      is_pq_encrypted: true,
      pq_fingerprint: 'fp-pq-987654',
    });
    vi.mocked(wasmCrypto.encryptPQFile).mockResolvedValue({
      ciphertext: new Uint8Array([1, 2, 3, 4]),
      plaintextSha256: 'a'.repeat(64),
      encryptedSize: 4,
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('requires explicit user confirmation before falling back to server-side PQ encapsulation for >100 MiB files', async () => {
    const user = userEvent.setup();
    const { container } = renderDropBoxRoute();

    expect(await screen.findByRole('heading', { name: 'Client Tax Intake' })).toBeInTheDocument();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();

    const oversizedFile = makeSizedFile('archive.tar', 120 * 1024 * 1024);
    fireEvent.change(fileInput!, { target: { files: [oversizedFile] } });

    // MUST prompt via alertdialog with focus moved inside, aria-describedby linked, and MUST NOT silently upload
    const consentDialog = await screen.findByRole('alertdialog');
    expect(consentDialog).toHaveTextContent(/File exceeds the 100 MiB browser E2EE limit/i);
    expect(consentDialog).toHaveTextContent(/archive\.tar/);
    expect(consentDialog).toHaveTextContent(/keep files at or under 100 MiB/i);
    expect(consentDialog).not.toHaveTextContent(/0x40 CLI/i);
    const descId = consentDialog.getAttribute('aria-describedby');
    expect(descId).toBeTruthy();
    expect(document.getElementById(descId!)).toHaveTextContent(/archive\.tar/);
    const dropZoneBtn = screen.getByRole('button', { name: 'Drop files or click to browse' });
    const dropZoneDescId = dropZoneBtn.getAttribute('aria-describedby');
    expect(dropZoneDescId).toBeTruthy();
    expect(document.getElementById(dropZoneDescId!)).toHaveTextContent(/Files <=100 MiB/i);
    const cancelBtn = screen.getByRole('button', { name: 'Cancel' });
    await waitFor(() => expect(cancelBtn).toHaveFocus());
    expect(dropboxService.uploadToDropBox).not.toHaveBeenCalled();
    expect(dropboxService.initPreEncryptedUpload).not.toHaveBeenCalled();
    expect(wasmCrypto.encryptPQFile).not.toHaveBeenCalled();

    await expectNoAxeViolations(container);

    // Escape dismisses alertdialog cleanly without uploading
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    });
    expect(dropboxService.uploadToDropBox).not.toHaveBeenCalled();

    // Selecting again, clicking Cancel also aborts cleanly
    fireEvent.change(fileInput!, { target: { files: [oversizedFile] } });
    expect(await screen.findByRole('alertdialog')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(dropboxService.uploadToDropBox).not.toHaveBeenCalled();

    // Selecting again and explicitly confirming starts server-side PQ encapsulation upload with AbortSignal
    fireEvent.change(fileInput!, { target: { files: [oversizedFile] } });
    expect(await screen.findByRole('alertdialog')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Upload with server-side PQ encapsulation/i }));

    await waitFor(() => {
      expect(dropboxService.uploadToDropBox).toHaveBeenCalledTimes(1);
    });
    const uploadCall = vi.mocked(dropboxService.uploadToDropBox).mock.calls[0];
    expect(uploadCall[0]).toBe('drop-tok-1');
    expect(uploadCall[1]).toBe(oversizedFile);
    expect(uploadCall[4]).toBeInstanceOf(AbortSignal);

    expect(
      await screen.findByText(/Sealed server-side with recipient PQ key \(>100 MiB\)/i)
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Download Receipt/i })).toBeInTheDocument();
  });

  it('rejects files exceeding max_file_size or remaining_bytes BEFORE showing the >100 MiB consent dialog', async () => {
    vi.mocked(dropboxService.getPublicDropBox).mockResolvedValue(
      makePqDropBox({
        max_file_size: 150 * 1024 * 1024,
        remaining_bytes: 110 * 1024 * 1024,
      })
    );

    const { container } = renderDropBoxRoute();
    expect(await screen.findByRole('heading', { name: 'Client Tax Intake' })).toBeInTheDocument();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');

    // Exceeds max_file_size (200 MiB > 150 MiB): must fail immediately without alertdialog
    const tooLargeForLimit = makeSizedFile('huge.tar', 200 * 1024 * 1024);
    fireEvent.change(fileInput!, { target: { files: [tooLargeForLimit] } });
    expect(await screen.findByText(/Exceeds max file size/i)).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();

    // Within max_file_size (130 MiB <= 150 MiB) but exceeds remaining_bytes (110 MiB): must fail without alertdialog
    const overQuotaFile = makeSizedFile('quota-buster.tar', 130 * 1024 * 1024);
    fireEvent.change(fileInput!, { target: { files: [overQuotaFile] } });
    expect(await screen.findByText(/Exceeds remaining quota/i)).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(dropboxService.uploadToDropBox).not.toHaveBeenCalled();
  });

  it('encrypts <=100 MiB files client-side via WASM without showing the >100 MiB consent gate', async () => {
    const { container } = renderDropBoxRoute();

    expect(await screen.findByRole('heading', { name: 'Client Tax Intake' })).toBeInTheDocument();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    const smallFile = new File(['secret-doc'], 'small.txt', { type: 'text/plain' });
    fireEvent.change(fileInput!, { target: { files: [smallFile] } });

    await waitFor(() => {
      expect(wasmCrypto.encryptPQFile).toHaveBeenCalledTimes(1);
      expect(dropboxService.uploadPreEncryptedToDropBox).toHaveBeenCalledTimes(1);
    });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(dropboxService.uploadToDropBox).not.toHaveBeenCalled();
    expect(
      await screen.findByText(/Encrypted in browser · X25519 \+ ML-KEM-768/i)
    ).toBeInTheDocument();
  });

  it('aborts in-flight public drop-box fetch on unmount', async () => {
    let capturedSignal: AbortSignal | undefined;
    vi.mocked(dropboxService.getPublicDropBox).mockImplementation((_token, signal) => {
      capturedSignal = signal;
      return new Promise(() => {});
    });

    const { unmount } = renderDropBoxRoute();

    await waitFor(() => {
      expect(capturedSignal).toBeDefined();
    });
    expect(capturedSignal?.aborted).toBe(false);

    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('displays an insecure-context warning banner when window.isSecureContext is false on PQ Drop-Box', async () => {
    const originalSecureContext = window.isSecureContext;
    Object.defineProperty(window, 'isSecureContext', {
      value: false,
      configurable: true,
      writable: true,
    });

    try {
      renderDropBoxRoute();
      expect(await screen.findByRole('heading', { name: 'Client Tax Intake' })).toBeInTheDocument();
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

  it('preserves exact nanosecond received_at and includes ciphertext_sha256, sha256_source, and plaintext_sha256_asserted in downloaded .txt receipt', async () => {
    const user = userEvent.setup();
    const exactReceivedAt = '2026-12-14T18:30:12.123456789Z';
    const ciphertextHash = 'c'.repeat(64);
    const assertedPlaintextHash = 'p'.repeat(64);

    vi.mocked(dropboxService.uploadPreEncryptedToDropBox).mockResolvedValue({
      id: 'f-e2ee-2',
      receipt_id: 'rcpt-e2ee-2',
      original_name: 'contract.pdf',
      size: 1234,
      mime_type: 'application/pdf',
      sha256: ciphertextHash,
      ciphertext_sha256: ciphertextHash,
      sha256_source: 'server_ciphertext_digest',
      plaintext_sha256_asserted: assertedPlaintextHash,
      received_at: exactReceivedAt,
      created_at: '2026-12-14T18:30:12Z',
      is_pq_encrypted: true,
      pq_fingerprint: 'fp-pq-987654',
      receipt_signature: 'sig-hmac-abcdef',
    });

    let capturedBlob: Blob | null = null;
    const createObjectUrlSpy = vi.spyOn(window.URL, 'createObjectURL').mockImplementation((obj) => {
      capturedBlob = obj as Blob;
      return 'blob:receipt-test';
    });
    const revokeObjectUrlSpy = vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    try {
      const { container } = renderDropBoxRoute();
      expect(await screen.findByRole('heading', { name: 'Client Tax Intake' })).toBeInTheDocument();

      const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
      fireEvent.change(fileInput!, {
        target: { files: [new File(['secret-pdf'], 'contract.pdf', { type: 'application/pdf' })] },
      });

      const downloadReceiptBtn = await screen.findByRole('button', { name: /Download Receipt/i });
      await user.click(downloadReceiptBtn);

      expect(capturedBlob).not.toBeNull();
      const receiptText = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(capturedBlob!);
      });

      expect(receiptText).toContain(`Received At (UTC)          : ${exactReceivedAt}`);
      expect(receiptText).toContain(`Ciphertext SHA-256         : ${ciphertextHash}`);
      expect(receiptText).toContain('SHA-256 Source             : server_ciphertext_digest');
      expect(receiptText).toContain(`Plaintext SHA-256 Asserted : ${assertedPlaintextHash}`);
      expect(receiptText).toContain('HMAC-SHA256 Sig            : sig-hmac-abcdef');
    } finally {
      createObjectUrlSpy.mockRestore();
      revokeObjectUrlSpy.mockRestore();
      clickSpy.mockRestore();
    }
  });
});
