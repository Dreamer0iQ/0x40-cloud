import { createContext, useContext } from 'react';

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

export interface ToastContextType {
    addToast: (
        message: string,
        type?: ToastType,
        titleOrOptions?: string | ToastOptions,
        duration?: number,
        action?: ToastAction
    ) => void;
    removeToast: (id: string) => void;
}

export const ToastContext = createContext<ToastContextType | undefined>(undefined);

export function useToast(): ToastContextType {
    const context = useContext(ToastContext);
    if (context === undefined) {
        throw new Error('useToast must be used within a ToastProvider');
    }
    return context;
}
