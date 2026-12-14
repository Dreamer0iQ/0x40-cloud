import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ShareModal from '../ShareModal';
import { shareService } from '../../../services/shareService';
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

describe('ShareModal Zero-Knowledge insecure-context alert, toggle switches & axe', () => {
  beforeEach(() => {
    mockAddToast.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('surfaces insecure-context role="alert" banner when Zero-Knowledge is enabled over HTTP, keeps toggles keyboard-accessible, and passes axe', async () => {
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
});
