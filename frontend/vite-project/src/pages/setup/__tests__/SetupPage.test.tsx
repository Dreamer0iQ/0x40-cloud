import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import SetupPage from '../SetupPage';
import { authService } from '../../../services/authService';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockNavigate = vi.fn();
const mockAddToast = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../services/authService', () => ({
  authService: {
    getSetupStatus: vi.fn(),
    initSetup: vi.fn(),
  },
}));

describe('SetupPage first-run initialization, toggle switch keyboard access & axe', () => {
  beforeEach(() => {
    mockNavigate.mockReset();
    mockAddToast.mockReset();
    vi.mocked(authService.getSetupStatus).mockResolvedValue({
      needs_setup: true,
      db_driver: 'postgres',
      storage_backend: 's3',
      version: '2.13.0',
    });
    vi.mocked(authService.initSetup).mockResolvedValue({
      id: 1,
      username: 'rootadmin',
      email: 'admin@example.com',
      role: 'admin',
      is_active: true,
      storage_limit: 0,
      totp_enabled: false,
      created_at: '2026-12-14T19:00:00Z',
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders first-run setup form with accessible toggle switch, aria-pressed password toggles, submits initSetup, and passes axe', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <MemoryRouter initialEntries={['/setup']}>
        <SetupPage />
      </MemoryRouter>
    );

    expect(
      await screen.findByRole('heading', { name: 'Welcome to 0x40 Cloud' })
    ).toBeInTheDocument();
    expect(screen.getByText('postgres')).toBeInTheDocument();
    expect(screen.getByText('s3')).toBeInTheDocument();

    const regToggle = screen.getByRole('checkbox', { name: /Disable public registration/i });
    expect(regToggle).toBeChecked();
    regToggle.focus();
    expect(regToggle).toHaveFocus();
    await user.click(regToggle);
    expect(regToggle).not.toBeChecked();

    // Password visibility toggle buttons expose aria-pressed
    const showPwBtn = screen.getByRole('button', { name: 'Show password' });
    const showConfirmBtn = screen.getByRole('button', { name: 'Show confirm password' });
    expect(showPwBtn).toHaveAttribute('aria-pressed', 'false');
    expect(showConfirmBtn).toHaveAttribute('aria-pressed', 'false');
    await user.click(showPwBtn);
    expect(screen.getByRole('button', { name: 'Hide password' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(showConfirmBtn);
    expect(screen.getByRole('button', { name: 'Hide confirm password' })).toHaveAttribute('aria-pressed', 'true');

    await expectNoAxeViolations(container);

    await user.type(screen.getByLabelText('Admin Username'), 'rootadmin');
    await user.type(screen.getByLabelText('Admin Email'), 'admin@example.com');
    await user.type(screen.getByLabelText('Password'), 'InitialPass!2026');
    await user.type(screen.getByLabelText('Confirm Password'), 'InitialPass!2026');
    await user.click(screen.getByRole('button', { name: 'Initialize Cloud' }));

    await waitFor(() => {
      expect(authService.initSetup).toHaveBeenCalledWith({
        username: 'rootadmin',
        email: 'admin@example.com',
        password: 'InitialPass!2026',
        confirm_password: 'InitialPass!2026',
        disable_registration: false,
      });
      expect(mockNavigate).toHaveBeenCalledWith('/dashboard', { replace: true });
    });
  });
});
