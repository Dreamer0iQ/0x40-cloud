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
  const [autoFocus, setAutoFocus] = useState(true);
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
    autoFocus,
  });

  return (
    <div>
      <button type="button" onClick={() => setOpen(true)}>
        Trigger Dialog
      </button>
      {open && (
        <div ref={dialogRef} role="dialog" aria-modal="true" aria-label="Sample dialog">
          <input type="file" style={{ display: 'none' }} data-testid="hidden-file-input" />
          <div hidden>
            <button type="button">Hidden Branch Button</button>
          </div>
          <button type="button" aria-hidden="true">
            Aria Hidden Button
          </button>
          <button type="button" onClick={() => setAutoFocus((prev) => !prev)}>
            First Action
          </button>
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

  it('moves focus into dialog, skips hidden elements during Tab trap, closes on Escape, and restores focus', async () => {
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

    // Wraps directly back to First Action — never focuses hidden file input, [hidden], or aria-hidden button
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

  it('preserves focus inside modal and opener restoration target when autoFocus toggles mid-modal', async () => {
    const user = userEvent.setup();

    render(<DialogHarness />);

    const trigger = screen.getByRole('button', { name: 'Trigger Dialog' });
    await user.click(trigger);

    const first = await screen.findByRole('button', { name: 'First Action' });
    await waitFor(() => {
      expect(first).toHaveFocus();
    });

    // Clicking First Action toggles autoFocus from true -> false (just like entering Edit mode in FilePreview)
    await user.click(first);
    expect(first).toHaveFocus();
    expect(trigger).not.toHaveFocus();

    // Toggling autoFocus back false -> true still must NOT yank focus away or overwrite previouslyFocused
    await user.click(first);
    expect(first).toHaveFocus();
    expect(trigger).not.toHaveFocus();

    // Closing the dialog must still restore focus to the original trigger button
    fireEvent.keyDown(window, { key: 'Escape' });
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
