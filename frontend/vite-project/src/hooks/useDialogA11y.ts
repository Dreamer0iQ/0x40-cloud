import { useEffect, type RefObject } from 'react';

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  '[href]',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export interface UseDialogA11yOptions {
  isOpen: boolean;
  containerRef: RefObject<HTMLElement | null>;
  onClose?: () => void;
  closeOnEscape?: boolean;
  /** Disable keyboard handling (e.g. while an inner modal is stacked above). */
  disabled?: boolean;
  /** Automatically move focus into the dialog when opened if focus is outside. */
  autoFocus?: boolean;
}

/**
 * Provides accessible modal dialog keyboard management:
 * - Traps Tab / Shift+Tab focus within `containerRef`
 * - Closes on Escape (unless `closeOnEscape` is false or `disabled` is true)
 * - Moves initial focus inside the dialog if not already inside
 * - Restores focus to the previously focused element on close / unmount
 */
export function useDialogA11y({
  isOpen,
  containerRef,
  onClose,
  closeOnEscape = true,
  disabled = false,
  autoFocus = true,
}: UseDialogA11yOptions): void {
  useEffect(() => {
    if (!isOpen) return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    let frameId: number | null = null;
    if (autoFocus) {
      frameId = requestAnimationFrame(() => {
        const container = containerRef.current;
        if (!container) return;
        const active = document.activeElement;
        if (active && container.contains(active)) return;
        const focusables = container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
        if (focusables.length > 0) {
          focusables[0].focus();
        } else if (container.tabIndex >= 0 || container.hasAttribute('tabindex')) {
          container.focus();
        }
      });
    }

    return () => {
      if (frameId !== null) {
        cancelAnimationFrame(frameId);
      }
      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus();
      }
    };
  }, [isOpen, containerRef, autoFocus]);

  useEffect(() => {
    if (!isOpen || disabled) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (closeOnEscape && onClose) {
          e.preventDefault();
          onClose();
        }
        return;
      }

      if (e.key !== 'Tab') return;
      const container = containerRef.current;
      if (!container) return;

      const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const activeEl = document.activeElement as HTMLElement | null;

      if (e.shiftKey) {
        if (!activeEl || activeEl === first || !container.contains(activeEl)) {
          e.preventDefault();
          last.focus();
        }
      } else if (!activeEl || activeEl === last || !container.contains(activeEl)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [isOpen, containerRef, onClose, closeOnEscape, disabled]);
}
