import { createContext, useContext, useState, type ReactNode, useCallback } from 'react';
import ToastContainer from '../elements/toast/toast';

export type ToastType = 'success' | 'error' | 'info' | 'warning';

export interface ToastAction {
    label: string;
    onClick: () => void | Promise<void>;
}

export interface ToastOptions {
    title?: string;
    duration?: number;
    action?: ToastAction;
}

export interface Toast {
    id: string;
    type: ToastType;
    message: string;
    title?: string;
    duration?: number;
    action?: ToastAction;
}

interface ToastContextType {
    addToast: (
        message: string,
        type?: ToastType,
        titleOrOptions?: string | ToastOptions,
        duration?: number,
        action?: ToastAction
    ) => void;
    removeToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextType | undefined>(undefined);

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

    return (
        <ToastContext.Provider value={{ addToast, removeToast }}>
            {children}
            <ToastContainer toasts={toasts} removeToast={removeToast} />
        </ToastContext.Provider>
    );
}

export function useToast() {
    const context = useContext(ToastContext);
    if (context === undefined) {
        throw new Error('useToast must be used within a ToastProvider');
    }
    return context;
}
