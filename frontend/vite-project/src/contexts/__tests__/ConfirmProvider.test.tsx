import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { ConfirmProvider, useConfirm, type ConfirmOptions } from '../confirmContext';

function ConfirmHarness({ options }: { options: ConfirmOptions }) {
  const confirm = useConfirm();
  const [result, setResult] = useState<string>('pending');

  const trigger = async () => {
    const ok = await confirm(options);
    setResult(ok ? 'confirmed' : 'cancelled');
  };

  return (
    <div>
      <button type="button" onClick={() => void trigger()}>
        Open Confirm
      </button>
      <span data-testid="confirm-result">{result}</span>
    </div>
  );
}

describe('ConfirmProvider accessibility & destructive safety', () => {
  afterEach(() => {
    cleanup();
  });

  it('focuses Cancel on destructive dialogs, disables Enter confirm, traps Tab, and resolves cleanly', async () => {
    const user = userEvent.setup();

    render(
      <ConfirmProvider>
        <ConfirmHarness
          options={{
            title: 'Delete Permanently',
            message: 'This file cannot be recovered.',
            confirmLabel: 'Delete Forever',
            danger: true,
          }}
        />
      </ConfirmProvider>
    );

    await user.click(screen.getByRole('button', { name: 'Open Confirm' }));

    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');

    const cancelBtn = screen.getByRole('button', { name: 'Cancel' });
    const confirmBtn = screen.getByRole('button', { name: 'Delete Forever' });

    await waitFor(() => {
      expect(cancelBtn).toHaveFocus();
    });

    // Global Enter-to-confirm MUST NOT fire on destructive dialogs
    fireEvent.keyDown(window, { key: 'Enter' });
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();
    expect(screen.getByTestId('confirm-result')).toHaveTextContent('pending');

    // Tab moves to confirmBtn, then wraps back to cancelBtn (focus trap)
    await user.tab();
    expect(confirmBtn).toHaveFocus();
    await user.tab();
    expect(cancelBtn).toHaveFocus();

    // Shift+Tab wraps back to confirmBtn
    await user.tab({ shift: true });
    expect(confirmBtn).toHaveFocus();

    // Clicking Confirm resolves true
    await user.click(confirmBtn);
    await waitFor(() => {
      expect(screen.getByTestId('confirm-result')).toHaveTextContent('confirmed');
    });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('resolves false on Escape for destructive dialogs', async () => {
    const user = userEvent.setup();

    render(
      <ConfirmProvider>
        <ConfirmHarness
          options={{
            title: 'Purge Trash',
            message: 'All items will be erased.',
            danger: true,
          }}
        />
      </ConfirmProvider>
    );

    await user.click(screen.getByRole('button', { name: 'Open Confirm' }));
    expect(await screen.findByRole('alertdialog')).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.getByTestId('confirm-result')).toHaveTextContent('cancelled');
    });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('focuses Confirm and resolves true on Enter for non-destructive dialogs', async () => {
    const user = userEvent.setup();

    render(
      <ConfirmProvider>
        <ConfirmHarness
          options={{
            title: 'Rotate Active File KEK',
            message: 'Proceed with O(1) KEK rotation?',
            confirmLabel: 'Rotate KEK',
          }}
        />
      </ConfirmProvider>
    );

    await user.click(screen.getByRole('button', { name: 'Open Confirm' }));
    const confirmBtn = await screen.findByRole('button', { name: 'Rotate KEK' });

    await waitFor(() => {
      expect(confirmBtn).toHaveFocus();
    });

    fireEvent.keyDown(window, { key: 'Enter' });
    await waitFor(() => {
      expect(screen.getByTestId('confirm-result')).toHaveTextContent('confirmed');
    });
  });
});
