import { useState, useEffect, useId, useRef } from 'react';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import styles from './folderNameModal.module.scss';

interface FolderNameModalProps {
    isOpen: boolean;
    defaultName: string;
    onConfirm: (folderName: string) => void;
    onCancel: () => void;
    title?: string;
    confirmText?: string;
}

export default function FolderNameModal({
    isOpen,
    defaultName,
    onConfirm,
    onCancel,
    title = 'Name your folder',
    confirmText = 'Upload'
}: FolderNameModalProps) {
    const [folderName, setFolderName] = useState(defaultName);
    const inputRef = useRef<HTMLInputElement>(null);
    const modalRef = useRef<HTMLDivElement>(null);
    const titleId = useId();

    useDialogA11y({
        isOpen,
        containerRef: modalRef,
        onClose: onCancel,
        autoFocus: false,
    });

    useEffect(() => {
        if (isOpen) {
            setFolderName(defaultName);
            // Фокусируемся на input и выделяем текст
            const timer = window.setTimeout(() => {
                inputRef.current?.focus();
                inputRef.current?.select();
            }, 50);
            return () => window.clearTimeout(timer);
        }
    }, [isOpen, defaultName]);

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        if (folderName.trim()) {
            onConfirm(folderName.trim());
        }
    };

    if (!isOpen) return null;

    return (
        <div className={styles.overlay} onClick={onCancel} role="presentation">
            <div
                ref={modalRef}
                className={styles.modal}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                onClick={(e) => e.stopPropagation()}
            >
                <h2 id={titleId} className={styles.title}>{title}</h2>
                <form onSubmit={handleSubmit}>
                    <input
                        ref={inputRef}
                        type="text"
                        className={styles.input}
                        value={folderName}
                        onChange={(e) => setFolderName(e.target.value)}
                        placeholder="Enter folder name..."
                        aria-label="Folder name"
                        maxLength={100}
                    />
                    <div className={styles.buttons}>
                        <button
                            type="button"
                            className={styles.cancelButton}
                            onClick={onCancel}
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            className={styles.confirmButton}
                            disabled={!folderName.trim()}
                        >
                            {confirmText}
                        </button>
                    </div>
                </form>
            </div>
        </div>
    );
}

