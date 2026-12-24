import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import SharedFiles from '../SharedFiles';
import { shareService } from '../../../services/shareService';
import { dropboxService } from '../../../services/dropboxService';
import { wasmCrypto } from '../../../utils/wasmCrypto';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockAddToast = vi.fn();
const mockConfirm = vi.fn();

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../contexts/confirmContext', () => ({
  useConfirm: () => mockConfirm,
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

describe('SharedFiles New ZK Share (Local File) entry point & axe', () => {
  beforeEach(() => {
    mockAddToast.mockReset();
    mockConfirm.mockReset().mockResolvedValue(true);
    vi.spyOn(shareService, 'listShares').mockResolvedValue([]);
    vi.spyOn(dropboxService, 'listDropBoxes').mockResolvedValue([]);
    vi.mocked(wasmCrypto.encryptZKFile).mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('opens ShareModal in local-file ZK mode from New ZK Share (Local File), uploads ciphertext, adds ZK row, and passes axe', async () => {
    const user = userEvent.setup();

    vi.mocked(wasmCrypto.encryptZKFile).mockResolvedValueOnce({
      ciphertext: new Uint8Array([1, 3, 5, 7]),
      keyB64: 'shared-page-key',
      plaintextSha256: 'e'.repeat(64),
      encryptedSize: 4,
    });
    vi.spyOn(shareService, 'createZKShare').mockResolvedValueOnce({
      id: 303,
      user_id: 7,
      token: 'zk-from-shared-page',
      share_type: 'file',
      is_zk: true,
      zk_file_name: 'secrets.txt',
      name: 'secrets.txt',
      has_password: false,
      allow_preview: true,
      burn_after_read: false,
      downloads: 0,
      created_at: '2026-12-24T17:00:00Z',
      updated_at: '2026-12-24T17:00:00Z',
    });

    const { container } = render(
      <MemoryRouter initialEntries={['/shared']}>
        <main>
          <SharedFiles />
        </main>
      </MemoryRouter>
    );

    const newZkButtons = await screen.findAllByRole('button', {
      name: /New ZK Share \(Local File\)/i,
    });
    expect(newZkButtons.length).toBeGreaterThanOrEqual(1);

    await user.click(newZkButtons[0]);

    const dialog = await screen.findByRole('dialog', {
      name: /New ZK Share \(Local File\)/i,
    });
    expect(dialog).toBeInTheDocument();

    const fileInput = dialog.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const localFile = new File(['local-only-secret'], 'secrets.txt', { type: 'text/plain' });
    fireEvent.change(fileInput!, { target: { files: [localFile] } });

    await user.click(screen.getByRole('button', { name: 'Encrypt & Create Link' }));

    await waitFor(() => {
      expect(screen.getByLabelText('Share link URL')).toHaveValue(
        `${window.location.origin}/share/zk-from-shared-page#key=shared-page-key`
      );
    });

    await user.click(screen.getByRole('button', { name: 'Done' }));

    expect(await screen.findByText('secrets.txt')).toBeInTheDocument();
    expect(screen.getByText('ZK')).toBeInTheDocument();

    await expectNoAxeViolations(container);
  });
});
