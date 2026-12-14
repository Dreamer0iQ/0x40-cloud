import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useRef, useState } from 'react';
import { getFocusableElements, useDialogA11y } from '../useDialogA11y';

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

  it('allows Tab focus to cycle cleanly into <video controls>, <audio controls>, and <iframe> inside modals', async () => {
    function MediaDialogHarness() {
      const dialogRef = useRef<HTMLDivElement>(null);
      useDialogA11y({
        isOpen: true,
        containerRef: dialogRef,
      });

      return (
        <div ref={dialogRef} role="dialog" aria-modal="true" aria-label="Media preview dialog">
          <button type="button">Close</button>
          <video data-testid="no-controls-video" />
          <video controls data-testid="controls-video" />
          <audio controls data-testid="controls-audio" />
          <iframe title="Non-focusable frame" tabIndex={-1} data-testid="unfocusable-iframe" />
          <iframe title="DOCX preview frame" data-testid="preview-iframe" />
        </div>
      );
    }

    render(<MediaDialogHarness />);

    const dialog = screen.getByRole('dialog', { name: 'Media preview dialog' });
    const closeBtn = screen.getByRole('button', { name: 'Close' });
    const noControlsVideo = screen.getByTestId('no-controls-video');
    const controlsVideo = screen.getByTestId('controls-video');
    const controlsAudio = screen.getByTestId('controls-audio');
    const unfocusableIframe = screen.getByTestId('unfocusable-iframe');
    const previewIframe = screen.getByTestId('preview-iframe');

    const focusables = getFocusableElements(dialog);
    expect(focusables).toEqual([closeBtn, controlsVideo, controlsAudio, previewIframe]);
    expect(focusables).not.toContain(noControlsVideo);
    expect(focusables).not.toContain(unfocusableIframe);

    await waitFor(() => {
      expect(closeBtn).toHaveFocus();
    });

    // Tab from Close button must NOT be intercepted/wrapped back to Close, allowing native Tab to enter <video controls>
    const tabFromClose = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(tabFromClose);
    expect(tabFromClose.defaultPrevented).toBe(false);

    // Shift+Tab from Close button wraps directly to the last focusable element (the DOCX <iframe>)
    const iframeFocusSpy = vi.spyOn(previewIframe, 'focus');
    const shiftTabFromClose = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(shiftTabFromClose);
    expect(shiftTabFromClose.defaultPrevented).toBe(true);
    expect(iframeFocusSpy).toHaveBeenCalledTimes(1);

    // Tab from the last focusable element (<iframe>) wraps cleanly back to Close button
    previewIframe.setAttribute('tabindex', '0');
    previewIframe.focus();
    expect(previewIframe).toHaveFocus();

    const tabFromIframe = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(tabFromIframe);
    expect(tabFromIframe.defaultPrevented).toBe(true);
    expect(closeBtn).toHaveFocus();
  });

  it('bails out on keydown when a later stacked dialog exists in DOM order or event is defaultPrevented', async () => {
    const user = userEvent.setup();
    const onBottomClose = vi.fn();
    const onTopClose = vi.fn();

    function StackedDialogsHarness() {
      const [topOpen, setTopOpen] = useState(false);
      const bottomRef = useRef<HTMLDivElement>(null);
      const topRef = useRef<HTMLDivElement>(null);

      useDialogA11y({
        isOpen: true,
        containerRef: bottomRef,
        onClose: onBottomClose,
      });

      useDialogA11y({
        isOpen: topOpen,
        containerRef: topRef,
        onClose: () => {
          onTopClose();
          setTopOpen(false);
        },
      });

      return (
        <div>
          <div ref={bottomRef} role="dialog" aria-modal="true" aria-label="Bottom Modal">
            <button type="button" onClick={() => setTopOpen(true)}>
              Open Top Modal
            </button>
            <button type="button">Bottom Secondary</button>
          </div>
          {topOpen && (
            <div ref={topRef} role="dialog" aria-modal="true" aria-label="Top Modal">
              <button type="button">Top First</button>
              <button type="button">Top Second</button>
            </div>
          )}
        </div>
      );
    }

    render(<StackedDialogsHarness />);

    const openTopBtn = screen.getByRole('button', { name: 'Open Top Modal' });
    await waitFor(() => expect(openTopBtn).toHaveFocus());

    // A defaultPrevented Escape event must be ignored by useDialogA11y
    const preventedEsc = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    preventedEsc.preventDefault();
    window.dispatchEvent(preventedEsc);
    expect(onBottomClose).not.toHaveBeenCalled();

    // Open stacked top modal (rendered later in DOM order)
    await user.click(openTopBtn);
    const topFirst = await screen.findByRole('button', { name: 'Top First' });
    const topSecond = screen.getByRole('button', { name: 'Top Second' });
    await waitFor(() => expect(topFirst).toHaveFocus());

    // Tab/Shift+Tab stays strictly inside Top Modal; Bottom Modal never steals focus
    await user.tab();
    expect(topSecond).toHaveFocus();
    await user.tab();
    expect(topFirst).toHaveFocus();
    await user.tab({ shift: true });
    expect(topSecond).toHaveFocus();

    // Escape closes ONLY Top Modal
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onTopClose).toHaveBeenCalledTimes(1);
    expect(onBottomClose).not.toHaveBeenCalled();
  });
});
