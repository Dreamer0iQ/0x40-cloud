import { useCallback, useEffect, useRef } from 'react';
import styles from './fileContextMenu.module.scss';

interface FileContextMenuProps {
    isOpen: boolean;
    onClose: () => void;
    onRename: () => void;
    onDelete: () => void;
    onDownload?: () => void;
    position?: { x: number; y: number };
}

export default function FileContextMenu({
    isOpen,
    onClose,
    onRename,
    onDelete,
    onDownload,
    position
}: FileContextMenuProps) {
    const menuRef = useRef<HTMLDivElement>(null);
    const triggerRef = useRef<HTMLElement | null>(null);

    const restoreTriggerFocus = useCallback(() => {
        const trigger = triggerRef.current;
        triggerRef.current = null;
        if (trigger && trigger.isConnected) {
            trigger.focus();
        }
    }, []);

    useEffect(() => {
        if (!isOpen) return;

        const active = document.activeElement;
        if (active instanceof HTMLElement && !menuRef.current?.contains(active)) {
            triggerRef.current = active;
        }

        const getMenuItems = () =>
            Array.from(
                menuRef.current?.querySelectorAll<HTMLButtonElement>(
                    'button[role="menuitem"]:not(:disabled)'
                ) ?? []
            );

        getMenuItems()[0]?.focus();

        const handleClickOutside = (event: MouseEvent) => {
            if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
                triggerRef.current = null;
                onClose();
            }
        };

        const handleKeyDown = (event: KeyboardEvent) => {
            if (event.defaultPrevented) return;
            if (event.key === 'Escape' || event.key === 'Tab') {
                event.preventDefault();
                event.stopPropagation();
                onClose();
                restoreTriggerFocus();
                return;
            }
            if (
                event.key === 'ArrowDown' ||
                event.key === 'ArrowUp' ||
                event.key === 'Home' ||
                event.key === 'End'
            ) {
                event.preventDefault();
                event.stopPropagation();
                const items = getMenuItems();
                if (items.length === 0) return;
                if (event.key === 'Home') {
                    items[0]?.focus();
                    return;
                }
                if (event.key === 'End') {
                    items[items.length - 1]?.focus();
                    return;
                }
                const idx = items.indexOf(document.activeElement as HTMLButtonElement);
                const nextIdx =
                    event.key === 'ArrowDown'
                        ? idx < 0 || idx >= items.length - 1
                            ? 0
                            : idx + 1
                        : idx <= 0
                            ? items.length - 1
                            : idx - 1;
                items[nextIdx]?.focus();
            }
        };

        document.addEventListener('mousedown', handleClickOutside);
        document.addEventListener('keydown', handleKeyDown);

        return () => {
            document.removeEventListener('mousedown', handleClickOutside);
            document.removeEventListener('keydown', handleKeyDown);
        };
    }, [isOpen, onClose, restoreTriggerFocus]);

    if (!isOpen) return null;

    return (
        <div
            ref={menuRef}
            role="menu"
            aria-label="File actions"
            className={styles.contextMenu}
            style={position ? { top: position.y, left: position.x } : undefined}
        >
            {onDownload && (
                <button type="button" role="menuitem" tabIndex={-1} className={styles.menuItem} onClick={onDownload}>
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                        <path d="M21 15V19C21 19.5304 20.7893 20.0391 20.4142 20.4142C20.0391 20.7893 19.5304 21 19 21H5C4.46957 21 3.96086 20.7893 3.58579 20.4142C3.21071 20.0391 3 19.5304 3 19V15M7 10L12 15M12 15L17 10M12 15V3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                    <span>Download</span>
                </button>
            )}
            <button type="button" role="menuitem" tabIndex={-1} className={styles.menuItem} onClick={onRename}>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                    <path d="M11 4H4C3.46957 4 2.96086 4.21071 2.58579 4.58579C2.21071 4.96086 2 5.46957 2 6V20C2 20.5304 2.21071 21.0391 2.58579 21.4142C2.96086 21.7893 3.46957 22 4 22H18C18.5304 22 19.0391 21.7893 19.4142 21.4142C19.7893 21.0391 20 20.5304 20 20V13" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    <path d="M18.5 2.50001C18.8978 2.10219 19.4374 1.87869 20 1.87869C20.5626 1.87869 21.1022 2.10219 21.5 2.50001C21.8978 2.89784 22.1213 3.4374 22.1213 4.00001C22.1213 4.56262 21.8978 5.10219 21.5 5.50001L12 15L8 16L9 12L18.5 2.50001Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Rename</span>
            </button>
            <button type="button" role="menuitem" tabIndex={-1} className={`${styles.menuItem} ${styles.danger}`} onClick={onDelete}>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                    <path d="M3 6H5H21" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    <path d="M8 6V4C8 3.46957 8.21071 2.96086 8.58579 2.58579C8.96086 2.21071 9.46957 2 10 2H14C14.5304 2 15.0391 2.21071 15.4142 2.58579C15.7893 2.96086 16 3.46957 16 4V6M19 6V20C19 20.5304 18.7893 21.0391 18.4142 21.4142C18.0391 21.7893 17.5304 22 17 22H7C6.46957 22 5.96086 21.7893 5.58579 21.4142C5.21071 21.0391 5 20.5304 5 20V6H19Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Delete</span>
            </button>
        </div>
    );
}
