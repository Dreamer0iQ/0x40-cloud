import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import styles from './confirmDialog.module.scss';

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
}

export type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>;

interface PendingConfirm {
  options: ConfirmOptions;
  resolve: (confirmed: boolean) => void;
}

const ConfirmContext = createContext<ConfirmFn | undefined>(undefined);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [queue, setQueue] = useState<PendingConfirm[]>([]);
  const queueRef = useRef<PendingConfirm[]>([]);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const confirmBtnRef = useRef<HTMLButtonElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const titleId = useId();
  const messageId = useId();

  useEffect(() => {
    return () => {
      // Resolve any pending dialogs on unmount to prevent dangling promises.
      const pending = queueRef.current;
      queueRef.current = [];
      for (const item of pending) {
        item.resolve(false);
      }
    };
  }, []);

  const confirm = useCallback<ConfirmFn>((options) => {
    return new Promise<boolean>((resolve) => {
      const nextQueue = [...queueRef.current, { options, resolve }];
      queueRef.current = nextQueue;
      setQueue(nextQueue);
    });
  }, []);

  const current = queue[0] ?? null;

  const resolveItem = useCallback((target: PendingConfirm, result: boolean) => {
    const idx = queueRef.current.indexOf(target);
    if (idx === -1) return;
    const nextQueue = [
      ...queueRef.current.slice(0, idx),
      ...queueRef.current.slice(idx + 1),
    ];
    queueRef.current = nextQueue;
    setQueue(nextQueue);
    target.resolve(result);
  }, []);

  useEffect(() => {
    if (!current) return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    // For destructive actions, focus Cancel so accidental Enter never triggers deletion.
    const frame = requestAnimationFrame(() => {
      if (current.options.danger) {
        cancelBtnRef.current?.focus();
      } else {
        confirmBtnRef.current?.focus();
      }
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        resolveItem(current, false);
        return;
      }

      if (e.key === 'Tab') {
        const modalEl = modalRef.current;
        if (!modalEl) return;
        e.stopPropagation();
        const focusables = Array.from(
          modalEl.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
          )
        );
        if (focusables.length === 0) {
          e.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const activeEl = document.activeElement as HTMLElement | null;
        if (e.shiftKey) {
          if (!activeEl || activeEl === first || !modalEl.contains(activeEl)) {
            e.preventDefault();
            last.focus();
          }
        } else if (!activeEl || activeEl === last || !modalEl.contains(activeEl)) {
          e.preventDefault();
          first.focus();
        }
        return;
      }

      // Disable global Enter-to-confirm on dangerous actions; only native button activation applies.
      if (e.key === 'Enter' && !current.options.danger) {
        e.preventDefault();
        e.stopPropagation();
        if (document.activeElement === cancelBtnRef.current) {
          resolveItem(current, false);
        } else {
          resolveItem(current, true);
        }
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('keydown', onKeyDown, true);
      previouslyFocused?.focus?.();
    };
  }, [current, resolveItem]);

  const confirmLabel =
    current?.options.confirmLabel ?? (current?.options.danger ? 'Delete' : 'Confirm');
  const cancelLabel = current?.options.cancelLabel ?? 'Cancel';

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {current && (
        <div
          className={styles.overlay}
          onClick={() => resolveItem(current, false)}
          role="presentation"
        >
          <div
            ref={modalRef}
            className={styles.modal}
            role="alertdialog"
            aria-modal="true"
            aria-labelledby={titleId}
            aria-describedby={messageId}
            onClick={(e) => e.stopPropagation()}
          >
            <div className={styles.body}>
              <div className={styles.titleRow}>
                {current.options.danger && <span className={styles.dangerDot} aria-hidden="true" />}
                <h2 id={titleId} className={styles.title}>
                  {current.options.title}
                </h2>
              </div>
              <p id={messageId} className={styles.message}>
                {current.options.message}
              </p>
            </div>
            <div className={styles.footer}>
              <button
                ref={cancelBtnRef}
                type="button"
                className={styles.cancelBtn}
                onClick={() => resolveItem(current, false)}
              >
                {cancelLabel}
              </button>
              <button
                ref={confirmBtnRef}
                type="button"
                className={`${styles.confirmBtn} ${current.options.danger ? styles.danger : ''}`}
                onClick={() => resolveItem(current, true)}
              >
                {confirmLabel}
              </button>
            </div>
          </div>
        </div>
      )}
    </ConfirmContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useConfirm(): ConfirmFn {
  const context = useContext(ConfirmContext);
  if (context === undefined) {
    throw new Error('useConfirm must be used within a ConfirmProvider');
  }
  return context;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useOptionalConfirm(): ConfirmFn | null {
  return useContext(ConfirmContext) ?? null;
}
