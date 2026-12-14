import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useRef, useState } from 'react';
import { useDialogA11y } from '../useDialogA11y';

function DialogHarness({
  closeOnEscape = true,
  disabled = false,
  onCloseSpy,
}: {
  closeOnEscape?: boolean;
  disabled?: boolean;
  onCloseSpy?: () => void;
}) {
  const [open, setOpen] = useState(false);
  const dialogRef = useRef<HTMLDivElement>(null);

  const handleClose = () => {
    onCloseSpy?.();
    setOpen(false);
  };

  useDialogA11y({
    isOpen: open,
    containerRef: dialogRef,
    onClose: handleClose,
    closeOnEscape,
    disabled,
  });

  return (
    <div>
      <button type="button" onClick={() => setOpen(true)}>
        Trigger Dialog
      </button>
      {open && (
        <div ref={dialogRef} role="dialog" aria-modal="true" aria-label="Sample dialog">
          <button type="button">First Action</button>
          <button type="button" onClick={handleClose}>
            Last Action
          </button>
        </div>
      )}
    </div>
  );
}

describe('useDialogA11y hook', () => {
  afterEach(() => {
    cleanup();
  });

  it('moves focus into dialog, traps Tab / Shift+Tab, closes on Escape, and restores focus', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    render(<DialogHarness onCloseSpy={onClose} />);

    const trigger = screen.getByRole('button', { name: 'Trigger Dialog' });
    await user.click(trigger);

    const first = await screen.findByRole('button', { name: 'First Action' });
    const last = screen.getByRole('button', { name: 'Last Action' });

    await waitFor(() => {
      expect(first).toHaveFocus();
    });

    await user.tab();
    expect(last).toHaveFocus();

    await user.tab();
    expect(first).toHaveFocus();

    await user.tab({ shift: true });
    expect(last).toHaveFocus();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      expect(trigger).toHaveFocus();
    });
  });

  it('suppresses Escape closing when closeOnEscape is false', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    render(<DialogHarness closeOnEscape={false} onCloseSpy={onClose} />);

    await user.click(screen.getByRole('button', { name: 'Trigger Dialog' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('suppresses keyboard handling when disabled is true (stacked modal)', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    render(<DialogHarness disabled={true} onCloseSpy={onClose} />);

    await user.click(screen.getByRole('button', { name: 'Trigger Dialog' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
  });
});
