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
const mockSetUser = vi.fn();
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
    setUser: mockSetUser,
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
    createToken: vi.fn(),
    setCachedUser: vi.fn(),
    getAuthProviders: vi.fn(),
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

  it('uses --token-stdin in CLI snippet, notes RCLONE_CONFIG_OX40_PASS, and enforces step-up password + 2FA when creating a PAT', async () => {
    const user = userEvent.setup();
    const { default: SettingsTokensTab } = await import('../SettingsTokensTab');

    vi.mocked(authService.createToken).mockResolvedValue({
      raw_token: '0x40_pat_secret_123456',
      token: {
        id: 'tok-1',
        name: 'CI Backup',
        prefix: '0x40_pat_sec',
        scopes: ['files:read', 'files:write', 'dav:read', 'dav:write', 'shares:write'],
        created_at: '2026-12-01T00:00:00Z',
      },
    });

    const { container } = render(
      <main>
        <SettingsTokensTab
          user={makeUser({ totp_enabled: true })}
          refreshUser={mockRefreshUser}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    // Check 0x40 CLI Quick Start uses --token-stdin (never --token argv)
    await user.click(await screen.findByRole('tab', { name: '0x40 CLI' }));
    const cliCode = container.querySelector('code[class*="snippetCode"]');
    expect(cliCode?.textContent).toContain("--token-stdin");
    expect(cliCode?.textContent).toContain("printf '%s\\n' '<TOKEN>' |");
    expect(cliCode?.textContent).not.toContain("--token '");

    // Check rclone Quick Start notes RCLONE_CONFIG_OX40_PASS and omits pass='<TOKEN>' argv
    await user.click(screen.getByRole('tab', { name: 'Linux / rclone' }));
    expect(screen.getByText(/RCLONE_CONFIG_OX40_PASS/)).toBeInTheDocument();
    const rcloneCode = container.querySelector('code[class*="snippetCode"]');
    expect(rcloneCode?.textContent).not.toContain("pass='");

    // Submit Create Personal Access Token with step-up password + 2FA code
    await user.type(screen.getByLabelText('Token Name'), 'CI Backup');
    await user.type(screen.getByLabelText('Current Password'), 'VaultPass!2026');
    await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '654321');
    await user.click(screen.getByRole('button', { name: 'Generate Token' }));

    await waitFor(() => {
      expect(authService.createToken).toHaveBeenCalledWith({
        name: 'CI Backup',
        scopes: ['files:read', 'files:write', 'dav:read', 'dav:write', 'shares:write'],
        expires_in_days: 90,
        current_password: 'VaultPass!2026',
        totp_code: '654321',
      });
    });

    await expectNoAxeViolations(container);
  });

  it('enforces step-up password + 2FA for Passkey enrollment and revocation and shows ./backend/storage rescue hint', async () => {
    const user = userEvent.setup();
    const originalPKC = window.PublicKeyCredential;
    const originalCredentials = navigator.credentials;

    Object.defineProperty(window, 'PublicKeyCredential', {
      value: function MockPublicKeyCredential() {},
      configurable: true,
      writable: true,
    });
    Object.defineProperty(navigator, 'credentials', {
      value: { create: vi.fn(), get: vi.fn() },
      configurable: true,
      writable: true,
    });

    try {
      vi.mocked(authService.listPasskeys).mockResolvedValue([
        {
          id: 'pk-1',
          name: 'YubiKey 5',
          created_at: '2026-01-01T00:00:00Z',
          last_used_at: null,
        },
      ]);
      vi.mocked(authService.registerPasskey).mockResolvedValue({
        id: 'pk-2',
        name: 'MacBook Touch ID',
        created_at: '2026-12-01T00:00:00Z',
      });
      vi.mocked(authService.deletePasskey).mockResolvedValue(undefined);

      const { container } = render(
        <main>
          <SettingsSecurityTab
            user={makeUser({ totp_enabled: true })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
          />
        </main>
      );

      // Verify offline rescue command uses ./backend/storage with --s3 / Docker volume note
      expect(
        await screen.findByText(
          '0x40 rescue --source ./backend/storage --key recovery-kit.txt --out ./restored'
        )
      ).toBeInTheDocument();
      expect(screen.getByText(/Docker \/ All-in-One deployments/i)).toBeInTheDocument();

      // Enroll Passkey with step-up password + 2FA
      await user.type(screen.getByLabelText('Passkey Name'), 'MacBook Touch ID');
      await user.type(screen.getByLabelText('Current Password'), 'VaultPass!2026');
      await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '112233');
      await user.click(screen.getByRole('button', { name: 'Add passkey' }));

      await waitFor(() => {
        expect(authService.registerPasskey).toHaveBeenCalledWith('MacBook Touch ID', {
          current_password: 'VaultPass!2026',
          totp_code: '112233',
        });
      });

      // Click Revoke -> opens accessible step-up modal dialog requiring password + 2FA
      await user.click(screen.getByRole('button', { name: 'Revoke' }));
      const revokeDialog = await screen.findByRole('dialog', { name: 'Revoke Passkey' });
      expect(revokeDialog).toBeInTheDocument();

      const modalPwInput = revokeDialog.querySelector<HTMLInputElement>('#passkey-revoke-password')!;
      const modalTotpInput = revokeDialog.querySelector<HTMLInputElement>('#passkey-revoke-totp')!;
      await user.type(modalPwInput, 'VaultPass!2026');
      await user.type(modalTotpInput, '445566');
      await user.click(screen.getByRole('button', { name: 'Revoke Passkey' }));

      await waitFor(() => {
        expect(authService.deletePasskey).toHaveBeenCalledWith('pk-1', {
          current_password: 'VaultPass!2026',
          totp_code: '445566',
        });
      });

      await expectNoAxeViolations(container);
    } finally {
      Object.defineProperty(window, 'PublicKeyCredential', {
        value: originalPKC,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(navigator, 'credentials', {
        value: originalCredentials,
        configurable: true,
        writable: true,
      });
    }
  });

  it('prompts for current_password before POST /auth/2fa/setup for local-password accounts and reveals QR setup', async () => {
    const user = userEvent.setup();
    vi.mocked(authService.setup2FA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_url: 'otpauth://totp/0x40:alice?secret=JBSWY3DPEHPK3PXP',
    });

    render(
      <main>
        <SettingsSecurityTab
          user={makeUser({ totp_enabled: false, has_local_password: true })}
          refreshUser={mockRefreshUser}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    await user.click(await screen.findByRole('button', { name: 'Enable 2FA' }));
    expect(authService.setup2FA).not.toHaveBeenCalled();

    const stepUpDialog = await screen.findByRole('dialog', { name: 'Confirm Password to Enable 2FA' });
    expect(stepUpDialog).toBeInTheDocument();

    await user.type(screen.getByLabelText('Current Password'), 'LocalSecret!2026');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    await waitFor(() => {
      expect(authService.setup2FA).toHaveBeenCalledWith({
        current_password: 'LocalSecret!2026',
      });
    });
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
  });

  it('shows recent SSO sign-in note and calls setup2FA({}) without password modal for passwordless SSO accounts', async () => {
    const user = userEvent.setup();
    vi.mocked(authService.setup2FA).mockResolvedValue({
      secret: 'SSOSECRETKEY1234',
      otpauth_url: 'otpauth://totp/0x40:sso?secret=SSOSECRETKEY1234',
    });

    render(
      <main>
        <SettingsSecurityTab
          user={makeUser({ totp_enabled: false, has_local_password: false })}
          refreshUser={mockRefreshUser}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    expect(
      await screen.findByText(/recent SSO sign-in within the last 10 minutes satisfies step-up verification/i)
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Enable 2FA' }));

    await waitFor(() => {
      expect(authService.setup2FA).toHaveBeenCalledWith({});
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(await screen.findByText('SSOSECRETKEY1234')).toBeInTheDocument();
  });

  it('unblocks passwordless SSO users (has_local_password=false) in Disable 2FA, Register Passkey, and Revoke Passkey with zero axe violations', async () => {
    const user = userEvent.setup();
    const originalPKC = window.PublicKeyCredential;
    const originalCredentials = navigator.credentials;

    Object.defineProperty(window, 'PublicKeyCredential', {
      value: function MockPublicKeyCredential() {},
      configurable: true,
      writable: true,
    });
    Object.defineProperty(navigator, 'credentials', {
      value: { create: vi.fn(), get: vi.fn() },
      configurable: true,
      writable: true,
    });

    try {
      vi.mocked(authService.listPasskeys).mockResolvedValue([
        {
          id: 'pk-sso',
          name: 'SSO YubiKey',
          created_at: '2026-01-01T00:00:00Z',
          last_used_at: null,
        },
      ]);
      vi.mocked(authService.registerPasskey).mockResolvedValue({
        id: 'pk-sso-2',
        name: 'Touch ID SSO',
        created_at: '2026-12-01T00:00:00Z',
      });
      vi.mocked(authService.deletePasskey).mockResolvedValue(undefined);

      const { container } = render(
        <main>
          <SettingsSecurityTab
            user={makeUser({ totp_enabled: true, has_local_password: false })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
          />
        </main>
      );

      expect(await screen.findByText('SSO YubiKey')).toBeInTheDocument();

      // No password inputs should be rendered for passwordless SSO user
      expect(screen.queryByLabelText('Account Password')).not.toBeInTheDocument();
      expect(screen.queryByLabelText('Current Password')).not.toBeInTheDocument();
      const ssoNotes = screen.getAllByRole('note');
      expect(ssoNotes.length).toBeGreaterThanOrEqual(2);
      expect(ssoNotes[0]).toHaveTextContent(/recent SSO sign-in within the last 10 minutes/i);

      // 1. Disable 2FA submits undefined password + code
      await user.type(screen.getByLabelText('TOTP or Backup Code'), '123456');
      await user.click(screen.getByRole('button', { name: 'Disable 2FA' }));
      await waitFor(() => {
        expect(authService.disable2FA).toHaveBeenCalledWith(undefined, '123456');
      });

      // 2. Register Passkey submits { totp_code } without current_password
      await user.type(screen.getByLabelText('Passkey Name'), 'Touch ID SSO');
      await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '654321');
      await user.click(screen.getByRole('button', { name: 'Add passkey' }));
      await waitFor(() => {
        expect(authService.registerPasskey).toHaveBeenCalledWith('Touch ID SSO', {
          totp_code: '654321',
        });
      });

      // 3. Revoke Passkey modal hides password input, shows SSO note, and submits { totp_code }
      await user.click(screen.getByRole('button', { name: 'Revoke' }));
      const revokeDialog = await screen.findByRole('dialog', { name: 'Revoke Passkey' });
      expect(revokeDialog.querySelector('#passkey-revoke-password')).toBeNull();
      expect(revokeDialog).toHaveTextContent(/recent SSO sign-in within the last 10 minutes/i);

      const modalTotpInput = revokeDialog.querySelector<HTMLInputElement>('#passkey-revoke-totp')!;
      await user.type(modalTotpInput, '998877');
      await user.click(screen.getByRole('button', { name: 'Revoke Passkey' }));

      await waitFor(() => {
        expect(authService.deletePasskey).toHaveBeenCalledWith('pk-sso', {
          totp_code: '998877',
        });
      });

      await expectNoAxeViolations(container);
    } finally {
      Object.defineProperty(window, 'PublicKeyCredential', {
        value: originalPKC,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(navigator, 'credentials', {
        value: originalCredentials,
        configurable: true,
        writable: true,
      });
    }
  });

  it('unblocks passwordless SSO users (has_local_password=false) when creating PATs in SettingsTokensTab with zero axe violations', async () => {
    const user = userEvent.setup();
    const { default: SettingsTokensTab } = await import('../SettingsTokensTab');

    vi.mocked(authService.createToken).mockResolvedValue({
      raw_token: '0x40_pat_sso_secret',
      token: {
        id: 'tok-sso',
        name: 'SSO Automation',
        prefix: '0x40_pat_sso',
        scopes: ['files:read', 'files:write', 'dav:read', 'dav:write', 'shares:write'],
        created_at: '2026-12-14T00:00:00Z',
      },
    });

    const { container } = render(
      <main>
        <SettingsTokensTab
          user={makeUser({ totp_enabled: true, has_local_password: false })}
          refreshUser={mockRefreshUser}
          onCopy={vi.fn().mockResolvedValue(undefined)}
          formatRelativeTime={() => 'Just now'}
        />
      </main>
    );

    expect(screen.queryByLabelText('Current Password')).not.toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent(
      /recent SSO sign-in within the last 10 minutes/i
    );

    await user.type(screen.getByLabelText('Token Name'), 'SSO Automation');
    await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '445566');
    await user.click(screen.getByRole('button', { name: 'Generate Token' }));

    await waitFor(() => {
      expect(authService.createToken).toHaveBeenCalledWith({
        name: 'SSO Automation',
        scopes: ['files:read', 'files:write', 'dav:read', 'dav:write', 'shares:write'],
        expires_in_days: 90,
        totp_code: '445566',
      });
    });

    await expectNoAxeViolations(container);
  });

  it('renders Set Local Password flow for passwordless SSO users in Settings and updates has_local_password on success', async () => {
    const user = userEvent.setup();
    mockSetUser.mockReset();
    mockCurrentUser = makeUser({ totp_enabled: false, has_local_password: false });

    const { container } = render(
      <main>
        <Settings />
      </main>
    );

    expect(screen.getByRole('heading', { name: 'Set Local Password' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Current Password')).not.toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent(
      /recent SSO sign-in within the last 10 minutes/i
    );

    await user.type(screen.getByLabelText('New Password'), 'FirstLocalPass!2026');
    await user.type(screen.getByLabelText('Confirm New Password'), 'FirstLocalPass!2026');
    await user.click(screen.getByRole('button', { name: 'Set Local Password' }));

    await waitFor(() => {
      expect(authService.changePassword).toHaveBeenCalledWith(
        undefined,
        'FirstLocalPass!2026',
        true,
        undefined
      );
      expect(mockSetUser).toHaveBeenCalledWith(
        expect.objectContaining({ has_local_password: true })
      );
      expect(mockRefreshUser).toHaveBeenCalledTimes(1);
    });
    expect(mockAddToast).toHaveBeenCalledWith('Local password set successfully', 'success');

    await expectNoAxeViolations(container);
  });

  it('shows OIDC Sign in again via SSO CTA on 403 requires_reauth and hides it with ForwardAuth guidance when oidc_enabled is false across all 6 Settings step-up flows', async () => {
    const user = userEvent.setup();
    const { default: SettingsTokensTab } = await import('../SettingsTokensTab');
    const reauthErr = {
      response: {
        status: 403,
        data: {
          error: 'fresh SSO sign-in required within the last 10 minutes',
          requires_reauth: true,
        },
      },
    };

    const originalPKC = window.PublicKeyCredential;
    const originalCredentials = navigator.credentials;
    Object.defineProperty(window, 'PublicKeyCredential', {
      value: function MockPublicKeyCredential() {},
      configurable: true,
      writable: true,
    });
    Object.defineProperty(navigator, 'credentials', {
      value: { create: vi.fn(), get: vi.fn() },
      configurable: true,
      writable: true,
    });

    try {
      // 1. Settings -> Set Local Password (oidc_enabled: true)
      mockCurrentUser = makeUser({ totp_enabled: false, has_local_password: false });
      vi.mocked(authService.getAuthProviders).mockResolvedValue({
        passkeys_enabled: true,
        oidc_enabled: true,
        forward_auth_enabled: false,
      });
      vi.mocked(authService.changePassword).mockRejectedValueOnce(reauthErr);

      const { container: pwOidcContainer, unmount: unmountPwOidc } = render(
        <main>
          <Settings />
        </main>
      );

      await user.type(screen.getByLabelText('New Password'), 'FirstLocalPass!2026');
      await user.type(screen.getByLabelText('Confirm New Password'), 'FirstLocalPass!2026');
      await user.click(screen.getByRole('button', { name: 'Set Local Password' }));

      const pwAlert = await screen.findByRole('alert');
      expect(pwAlert).toHaveTextContent(/fresh SSO sign-in required within the last 10 minutes/i);
      const pwLink = await screen.findByRole('link', { name: 'Sign in again via SSO' });
      expect(pwLink).toHaveAttribute('href', '/api/auth/oidc/login?step_up=1');
      await expectNoAxeViolations(pwOidcContainer);
      unmountPwOidc();

      // 1b. Settings -> Set Local Password (oidc_enabled: false -> ForwardAuth guidance, no OIDC link)
      vi.mocked(authService.getAuthProviders).mockResolvedValue({
        passkeys_enabled: true,
        oidc_enabled: false,
        forward_auth_enabled: true,
      });
      vi.mocked(authService.changePassword).mockRejectedValueOnce(reauthErr);

      const { container: pwFaContainer, unmount: unmountPwFa } = render(
        <main>
          <Settings />
        </main>
      );

      await user.type(screen.getByLabelText('New Password'), 'FirstLocalPass!2026');
      await user.type(screen.getByLabelText('Confirm New Password'), 'FirstLocalPass!2026');
      await user.click(screen.getByRole('button', { name: 'Set Local Password' }));

      const pwFaAlert = await screen.findByRole('alert');
      expect(pwFaAlert).toHaveTextContent(/header-only ForwardAuth/i);
      expect(screen.queryByRole('link', { name: /Sign in again via SSO/i })).not.toBeInTheDocument();
      expect(pwFaContainer.querySelector('a[href*="/auth/oidc/login"]')).toBeNull();
      await expectNoAxeViolations(pwFaContainer);
      unmountPwFa();

      // 2. SettingsSecurityTab -> Enable 2FA (handleStart2FA, oidc_enabled: true)
      vi.mocked(authService.getAuthProviders).mockResolvedValue({
        passkeys_enabled: true,
        oidc_enabled: true,
        forward_auth_enabled: false,
      });
      vi.mocked(authService.setup2FA).mockRejectedValueOnce(reauthErr);

      const { unmount: unmountStart2fa } = render(
        <main>
          <SettingsSecurityTab
            user={makeUser({ totp_enabled: false, has_local_password: false })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
          />
        </main>
      );

      await user.click(await screen.findByRole('button', { name: 'Enable 2FA' }));
      expect(await screen.findByRole('alert')).toHaveTextContent(/fresh SSO sign-in required/i);
      expect(await screen.findByRole('link', { name: 'Sign in again via SSO' })).toHaveAttribute(
        'href',
        '/api/auth/oidc/login?step_up=1'
      );
      unmountStart2fa();

      // 3, 4, 5. SettingsSecurityTab -> Disable 2FA, Register Passkey, Delete Passkey
      vi.mocked(authService.listPasskeys).mockResolvedValue([
        {
          id: 'pk-stale',
          name: 'Stale Key',
          created_at: '2026-01-01T00:00:00Z',
          last_used_at: null,
        },
      ]);
      vi.mocked(authService.disable2FA).mockRejectedValueOnce(reauthErr);
      vi.mocked(authService.registerPasskey).mockRejectedValueOnce(reauthErr);
      vi.mocked(authService.deletePasskey).mockRejectedValueOnce(reauthErr);

      const { unmount: unmountSecOidc } = render(
        <main>
          <SettingsSecurityTab
            user={makeUser({ totp_enabled: true, has_local_password: false })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
            oidcEnabled={true}
          />
        </main>
      );

      // 3. Disable 2FA
      await user.type(screen.getByLabelText('TOTP or Backup Code'), '123456');
      await user.click(screen.getByRole('button', { name: 'Disable 2FA' }));
      await waitFor(() => {
        expect(screen.getAllByRole('link', { name: 'Sign in again via SSO' })).toHaveLength(1);
      });

      // 4. Register Passkey
      await user.type(screen.getByLabelText('Passkey Name'), 'New Passkey');
      await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '654321');
      await user.click(screen.getByRole('button', { name: 'Add passkey' }));
      await waitFor(() => {
        expect(screen.getAllByRole('link', { name: 'Sign in again via SSO' })).toHaveLength(2);
      });

      // 5. Delete Passkey modal
      await user.click(await screen.findByRole('button', { name: 'Revoke' }));
      const revokeDialog = await screen.findByRole('dialog', { name: 'Revoke Passkey' });
      const modalTotpInput = revokeDialog.querySelector<HTMLInputElement>('#passkey-revoke-totp')!;
      await user.type(modalTotpInput, '111222');
      await user.click(screen.getByRole('button', { name: 'Revoke Passkey' }));
      await waitFor(() => {
        expect(
          revokeDialog.querySelector('a[href="/api/auth/oidc/login?step_up=1"]')
        ).not.toBeNull();
      });
      unmountSecOidc();

      // 6a. SettingsTokensTab -> createToken (oidc_enabled: true)
      vi.mocked(authService.getAuthProviders).mockResolvedValue({
        passkeys_enabled: true,
        oidc_enabled: true,
        forward_auth_enabled: false,
      });
      vi.mocked(authService.createToken).mockRejectedValueOnce(reauthErr);

      const { unmount: unmountTokOidc } = render(
        <main>
          <SettingsTokensTab
            user={makeUser({ totp_enabled: false, has_local_password: false })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
          />
        </main>
      );

      await user.type(screen.getByLabelText('Token Name'), 'Stale SSO PAT');
      await user.click(screen.getByRole('button', { name: 'Generate Token' }));
      expect(await screen.findByRole('alert')).toHaveTextContent(/fresh SSO sign-in required/i);
      expect(await screen.findByRole('link', { name: 'Sign in again via SSO' })).toHaveAttribute(
        'href',
        '/api/auth/oidc/login?step_up=1'
      );
      unmountTokOidc();

      // 6b. SettingsTokensTab -> createToken (oidc_enabled: false)
      vi.mocked(authService.getAuthProviders).mockResolvedValue({
        passkeys_enabled: true,
        oidc_enabled: false,
        forward_auth_enabled: true,
      });
      vi.mocked(authService.createToken).mockRejectedValueOnce(reauthErr);

      const { container: tokFaContainer } = render(
        <main>
          <SettingsTokensTab
            user={makeUser({ totp_enabled: false, has_local_password: false })}
            refreshUser={mockRefreshUser}
            onCopy={vi.fn().mockResolvedValue(undefined)}
            formatRelativeTime={() => 'Just now'}
          />
        </main>
      );

      await user.type(screen.getByLabelText('Token Name'), 'ForwardAuth PAT');
      await user.click(screen.getByRole('button', { name: 'Generate Token' }));
      const tokFaAlert = await screen.findByRole('alert');
      expect(tokFaAlert).toHaveTextContent(/header-only ForwardAuth/i);
      expect(screen.queryByRole('link', { name: /Sign in again via SSO/i })).not.toBeInTheDocument();
      expect(tokFaContainer.querySelector('a[href*="/auth/oidc/login"]')).toBeNull();
      await expectNoAxeViolations(tokFaContainer);
    } finally {
      Object.defineProperty(window, 'PublicKeyCredential', {
        value: originalPKC,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(navigator, 'credentials', {
        value: originalCredentials,
        configurable: true,
        writable: true,
      });
    }
  });
});
