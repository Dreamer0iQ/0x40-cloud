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
  const confirmBtnRef = useRef<HTMLButtonElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const titleId = useId();
  const messageId = useId();

  useEffect(() => {
    queueRef.current = queue;
  }, [queue]);

  useEffect(() => {
    return () => {
      // Resolve any pending dialogs on unmount to prevent dangling promises.
      for (const item of queueRef.current) {
        item.resolve(false);
      }
    };
  }, []);

  const confirm = useCallback<ConfirmFn>((options) => {
    return new Promise<boolean>((resolve) => {
      setQueue((prev) => [...prev, { options, resolve }]);
    });
  }, []);

  const current = queue[0] ?? null;

  const resolveCurrent = useCallback((result: boolean) => {
    setQueue((prev) => {
      if (prev.length === 0) return prev;
      const [active, ...rest] = prev;
      active.resolve(result);
      return rest;
    });
  }, []);

  useEffect(() => {
    if (!current) return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    // Focus the primary action (or cancel first if user prefers explicit tab, while Enter confirms).
    const frame = requestAnimationFrame(() => {
      confirmBtnRef.current?.focus();
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        resolveCurrent(false);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        e.stopPropagation();
        if (document.activeElement === cancelBtnRef.current) {
          resolveCurrent(false);
        } else {
          resolveCurrent(true);
        }
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('keydown', onKeyDown, true);
      previouslyFocused?.focus?.();
    };
  }, [current, resolveCurrent]);

  const confirmLabel =
    current?.options.confirmLabel ?? (current?.options.danger ? 'Delete' : 'Confirm');
  const cancelLabel = current?.options.cancelLabel ?? 'Cancel';

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {current && (
        <div
          className={styles.overlay}
          onClick={() => resolveCurrent(false)}
          role="presentation"
        >
          <div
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
                onClick={() => resolveCurrent(false)}
              >
                {cancelLabel}
              </button>
              <button
                ref={confirmBtnRef}
                type="button"
                className={`${styles.confirmBtn} ${current.options.danger ? styles.danger : ''}`}
                onClick={() => resolveCurrent(true)}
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
