import { useState, type ReactNode, useCallback, useMemo } from 'react';
import ToastContainer from '../elements/toast/toast';
import {
    ToastContext,
    type Toast,
    type ToastAction,
    type ToastOptions,
    type ToastType,
} from './useToast';

export type { Toast, ToastAction, ToastOptions, ToastType };

export function ToastProvider({ children }: { children: ReactNode }) {
    const [toasts, setToasts] = useState<Toast[]>([]);

    const addToast = useCallback(
        (
            message: string,
            type: ToastType = 'info',
            titleOrOptions?: string | ToastOptions,
            duration?: number,
            action?: ToastAction
        ) => {
            const id =
                typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
                    ? crypto.randomUUID()
                    : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

            let resolvedTitle: string | undefined;
            let resolvedDuration = duration ?? 5000;
            let resolvedAction = action;

            if (titleOrOptions && typeof titleOrOptions === 'object') {
                resolvedTitle = titleOrOptions.title;
                if (titleOrOptions.duration !== undefined) {
                    resolvedDuration = titleOrOptions.duration;
                }
                if (titleOrOptions.action !== undefined) {
                    resolvedAction = titleOrOptions.action;
                }
            } else {
                resolvedTitle = titleOrOptions;
            }

            setToasts((prev) => [
                ...prev,
                {
                    id,
                    message,
                    type,
                    title: resolvedTitle,
                    duration: resolvedDuration,
                    action: resolvedAction,
                },
            ]);
        },
        []
    );

    const removeToast = useCallback((id: string) => {
        setToasts((prev) => prev.filter((toast) => toast.id !== id));
    }, []);

    const value = useMemo(() => ({ addToast, removeToast }), [addToast, removeToast]);

    return (
        <ToastContext.Provider value={value}>
            {children}
            <ToastContainer toasts={toasts} removeToast={removeToast} />
        </ToastContext.Provider>
    );
}
