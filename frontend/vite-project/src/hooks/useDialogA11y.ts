import { useEffect, useRef, type RefObject } from 'react';

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  '[href]',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'video[controls]',
  'audio[controls]',
  'iframe:not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function isNativeMediaOrFrame(el: HTMLElement): boolean {
  const tag = el.tagName;
  if (tag === 'IFRAME') return true;
  if ((tag === 'VIDEO' || tag === 'AUDIO') && el.hasAttribute('controls')) return true;
  return false;
}

function isElementFocusableVisible(el: HTMLElement, container: HTMLElement): boolean {
  if (el.hasAttribute('disabled')) {
    return false;
  }

  if (isNativeMediaOrFrame(el)) {
    const explicitTabIndex = el.getAttribute('tabindex');
    if (explicitTabIndex !== null && Number.parseInt(explicitTabIndex, 10) < 0) {
      return false;
    }
  } else if (el.tabIndex < 0) {
    return false;
  }

  let current: HTMLElement | null = el;
  while (current && current !== container.parentElement) {
    if (
      current.hasAttribute('hidden') ||
      current.hasAttribute('inert') ||
      current.getAttribute('aria-hidden') === 'true'
    ) {
      return false;
    }

    if (current.style.display === 'none' || current.style.visibility === 'hidden') {
      return false;
    }

    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      const computed = window.getComputedStyle(current);
      if (computed.display === 'none' || computed.visibility === 'hidden') {
        return false;
      }
    }

    // Defensive check for CSS-module hidden file inputs when stylesheets are not loaded (e.g. jsdom).
    if (current.tagName === 'INPUT' && (current as HTMLInputElement).type === 'file') {
      for (const cls of Array.from(current.classList)) {
        if (/hiddenInput/i.test(cls)) {
          return false;
        }
      }
    }

    current = current.parentElement;
  }

  return true;
}

const DIALOG_SELECTOR = '[role="dialog"], [role="alertdialog"]';

export function isTopMostDialog(container: HTMLElement): boolean {
  const dialogs = Array.from(document.querySelectorAll<HTMLElement>(DIALOG_SELECTOR));
  if (dialogs.length === 0) return true;
  const selfIsDialog = container.matches(DIALOG_SELECTOR);
  for (const dialog of dialogs) {
    if (dialog === container) continue;
    if (dialog.contains(container)) continue;
    if (!selfIsDialog && container.contains(dialog)) continue;
    if ((container.compareDocumentPosition(dialog) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0) {
      return false;
    }
  }
  return true;
}

export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) =>
    isElementFocusableVisible(el, container)
  );
}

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
 * - Traps Tab / Shift+Tab focus within visible focusable elements inside `containerRef`
 * - Closes on Escape (unless `closeOnEscape` is false or `disabled` is true)
 * - Moves initial focus inside the dialog if not already inside (without re-running when `autoFocus` toggles)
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
  const autoFocusRef = useRef(autoFocus);
  autoFocusRef.current = autoFocus;

  useEffect(() => {
    if (!isOpen) return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    let frameId: number | null = null;
    if (autoFocusRef.current) {
      frameId = requestAnimationFrame(() => {
        const container = containerRef.current;
        if (!container) return;
        const active = document.activeElement;
        if (active && container.contains(active)) return;
        const focusables = getFocusableElements(container);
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
  }, [isOpen, containerRef]);

  useEffect(() => {
    if (!isOpen || disabled) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      const container = containerRef.current;
      if (!container || !isTopMostDialog(container)) return;

      if (e.key === 'Escape') {
        if (closeOnEscape && onClose) {
          e.preventDefault();
          onClose();
        }
        return;
      }

      if (e.key !== 'Tab') return;

      const focusables = getFocusableElements(container);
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
