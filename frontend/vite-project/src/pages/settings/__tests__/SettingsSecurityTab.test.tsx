import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import Settings from '../Settings';
import SettingsSecurityTab from '../SettingsSecurityTab';
import { authService } from '../../../services/authService';
import type { User } from '../../../types/auth';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockAddToast = vi.fn();
const mockConfirm = vi.fn();
const mockRefreshUser = vi.fn();
let mockCurrentUser: User;

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../contexts/confirmContext', () => ({
  useConfirm: () => mockConfirm,
}));

vi.mock('../../../contexts/useAuth', () => ({
  useAuth: () => ({
    user: mockCurrentUser,
    loading: false,
    refreshUser: mockRefreshUser,
  }),
}));

vi.mock('../../../services/authService', () => ({
  authService: {
    changePassword: vi.fn(),
    getSessions: vi.fn(),
    revokeSession: vi.fn(),
    revokeOtherSessions: vi.fn(),
    listPasskeys: vi.fn(),
    setup2FA: vi.fn(),
    verify2FA: vi.fn(),
    disable2FA: vi.fn(),
    registerPasskey: vi.fn(),
    deletePasskey: vi.fn(),
    listTokens: vi.fn(),
  },
}));

function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: 7,
    username: 'alice',
    email: 'alice@example.com',
    role: 'user',
    is_active: true,
    storage_limit: 10 * 1024 * 1024 * 1024,
    totp_enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

describe('Settings Change Password 2FA enforcement & SettingsSecurityTab accessibility', () => {
  beforeEach(() => {
    mockCurrentUser = makeUser({ totp_enabled: true });
    mockAddToast.mockReset();
    mockConfirm.mockReset().mockResolvedValue(true);
    mockRefreshUser.mockReset().mockResolvedValue(undefined);
    vi.mocked(authService.changePassword).mockResolvedValue({ message: 'password changed successfully' });
    vi.mocked(authService.getSessions).mockResolvedValue([]);
    vi.mocked(authService.listPasskeys).mockResolvedValue([]);
    vi.mocked(authService.disable2FA).mockResolvedValue({ enabled: false });
    vi.mocked(authService.listTokens).mockResolvedValue([]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('requires 2FA / backup code when user.totp_enabled is true and sends totp_code on password change', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <main>
        <Settings />
      </main>
    );

    const curInput = screen.getByLabelText('Current Password');
    const newInput = screen.getByLabelText('New Password');
    const confirmInput = screen.getByLabelText('Confirm New Password');
    const totpInput = screen.getByLabelText('2FA Authenticator or Backup Code');

    expect(totpInput).toBeRequired();

    await user.type(curInput, 'OldPass!2026');
    await user.type(newInput, 'NewPass!2026');
    await user.type(confirmInput, 'NewPass!2026');

    // Whitespace-only 2FA code must be rejected client-side before hitting the API
    await user.type(totpInput, '   ');
    fireEvent.submit(totpInput.closest('form')!);

    expect(authService.changePassword).not.toHaveBeenCalled();
    expect(mockAddToast).toHaveBeenCalledWith(
      'Enter your 2FA authenticator or backup code to change your password',
      'error'
    );

    // Valid TOTP / backup code submits with trimmed totp_code
    await user.clear(totpInput);
    await user.type(totpInput, ' 654321 ');
    await user.click(screen.getByRole('button', { name: 'Update Password' }));

    await waitFor(() => {
      expect(authService.changePassword).toHaveBeenCalledWith(
        'OldPass!2026',
        'NewPass!2026',
        true,
        '654321'
      );
    });
    expect(mockAddToast).toHaveBeenCalledWith('Password updated successfully', 'success');

    await expectNoAxeViolations(container);
  });

  it('omits 2FA input when totp_enabled is false and refreshes user if backend returns requires_2fa', async () => {
    const user = userEvent.setup();
    mockCurrentUser = makeUser({ totp_enabled: false });
    vi.mocked(authService.changePassword).mockRejectedValueOnce({
      response: {
        status: 403,
        data: { error: '2FA code is required to change password', requires_2fa: true },
      },
    });

    render(
      <main>
        <Settings />
      </main>
    );

    expect(screen.queryByLabelText('2FA Authenticator or Backup Code')).not.toBeInTheDocument();

    await user.type(screen.getByLabelText('Current Password'), 'OldPass!2026');
    await user.type(screen.getByLabelText('New Password'), 'NewPass!2026');
    await user.type(screen.getByLabelText('Confirm New Password'), 'NewPass!2026');
    await user.click(screen.getByRole('button', { name: 'Update Password' }));

    await waitFor(() => {
      expect(authService.changePassword).toHaveBeenCalledWith(
        'OldPass!2026',
        'NewPass!2026',
        true,
        undefined
      );
      expect(mockRefreshUser).toHaveBeenCalledTimes(1);
    });
    expect(mockAddToast).toHaveBeenCalledWith('2FA code is required to change password', 'error');
  });

  it('supports keyboard tablist switching to Security & 2FA tab and renders SettingsSecurityTab with zero axe violations', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <main>
        <Settings />
      </main>
    );

    const profileTab = screen.getByRole('tab', { name: /Profile & Password/i });
    const securityTab = screen.getByRole('tab', { name: /Security & 2FA/i });

    profileTab.focus();
    fireEvent.keyDown(profileTab, { key: 'ArrowRight' });

    await waitFor(() => {
      expect(securityTab).toHaveFocus();
      expect(securityTab).toHaveAttribute('aria-selected', 'true');
    });

    // SettingsSecurityTab renders Disable 2FA form when totp_enabled is true
    expect(await screen.findByText('Disable Two-Factor Authentication')).toBeInTheDocument();

    await user.type(screen.getByLabelText('Account Password'), 'CurrentPass!2026');
    await user.type(screen.getByLabelText('TOTP or Backup Code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Disable 2FA' }));

    await waitFor(() => {
      expect(authService.disable2FA).toHaveBeenCalledWith('CurrentPass!2026', '123456');
      expect(mockRefreshUser).toHaveBeenCalled();
    });

    await expectNoAxeViolations(container);
  });

  it('renders honest reverse-proxy TLS 1.3 X25519MLKEM768 text and passes axe on SettingsSecurityTab when 2FA is off', async () => {
    const disabledUser = makeUser({ totp_enabled: false });
    const { container } = render(
      <main>
        <SettingsSecurityTab
          user={disabledUser}
          refreshUser={mockRefreshUser}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    expect(await screen.findByRole('button', { name: 'Enable 2FA' })).toBeInTheDocument();
    expect(
      screen.getByText('TLS 1.3 X25519MLKEM768 (when terminated via compatible reverse proxy)')
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Post-quantum key exchange — X25519MLKEM768/i)
    ).not.toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it('implements complete WAI-ARIA tablist/tab/tabpanel keyboard navigation in SettingsTokensTab with zero axe violations', async () => {
    const { default: SettingsTokensTab } = await import('../SettingsTokensTab');

    const { container } = render(
      <main>
        <SettingsTokensTab
          user={makeUser()}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    const macTab = await screen.findByRole('tab', { name: 'macOS Finder' });
    const winTab = screen.getByRole('tab', { name: 'Windows' });
    const cliTab = screen.getByRole('tab', { name: '0x40 CLI' });

    expect(macTab).toHaveAttribute('aria-selected', 'true');
    expect(macTab).toHaveAttribute('tabindex', '0');
    expect(winTab).toHaveAttribute('tabindex', '-1');

    const panelId = macTab.getAttribute('aria-controls');
    expect(panelId).toBeTruthy();
    const panel = screen.getByRole('tabpanel');
    expect(panel).toHaveAttribute('id', panelId!);
    expect(panel).toHaveAttribute('aria-labelledby', macTab.id);

    // ArrowRight moves selection & focus to Windows tab and updates tabpanel linkage
    macTab.focus();
    fireEvent.keyDown(macTab, { key: 'ArrowRight' });
    await waitFor(() => {
      expect(winTab).toHaveFocus();
      expect(winTab).toHaveAttribute('aria-selected', 'true');
      expect(winTab).toHaveAttribute('tabindex', '0');
      expect(macTab).toHaveAttribute('tabindex', '-1');
    });

    // End jumps to last tab (0x40 CLI)
    fireEvent.keyDown(winTab, { key: 'End' });
    await waitFor(() => {
      expect(cliTab).toHaveFocus();
      expect(cliTab).toHaveAttribute('aria-selected', 'true');
    });

    // Home jumps back to macOS Finder
    fireEvent.keyDown(cliTab, { key: 'Home' });
    await waitFor(() => {
      expect(macTab).toHaveFocus();
      expect(macTab).toHaveAttribute('aria-selected', 'true');
    });

    await expectNoAxeViolations(container);
  });
});
