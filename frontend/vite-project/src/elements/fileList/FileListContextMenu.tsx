import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { FileMetadata } from '../../types/file';
import styles from './fileList.module.scss';
import {
  buildFolderPath,
  canCopyItem,
  canMoveOrCopyItem,
  clampContextMenuPosition,
  isFolderItem,
  type ContextMenuState,
  type FileListMode,
} from './fileListHelpers';

export interface FileListContextMenuProps {
  contextMenu: ContextMenuState | null;
  mode: FileListMode;
  currentPath: string;
  onClose: () => void;
  onOpenFolder: (folder: FileMetadata) => void;
  onPreview: (file: FileMetadata) => void;
  onDownloadFile: (file: FileMetadata) => void;
  onDownloadFolder: (folder: FileMetadata) => void;
  onInspect: (item: FileMetadata) => void;
  onMove: (item: FileMetadata) => void;
  onCopy: (item: FileMetadata) => void;
  onVersionHistory: (file: FileMetadata) => void;
  onShareFile: (file: FileMetadata) => void;
  onShareFolder: (folder: FileMetadata) => void;
  onCreateDropBox: (folderPath: string) => void;
  onRename: (item: FileMetadata) => void;
  onToggleStar: (item: FileMetadata) => void;
  onRestore: (file: FileMetadata) => void;
  onDelete: (item: FileMetadata) => void;
}

export default function FileListContextMenu({
  contextMenu,
  mode,
  currentPath,
  onClose,
  onOpenFolder,
  onPreview,
  onDownloadFile,
  onDownloadFolder,
  onInspect,
  onMove,
  onCopy,
  onVersionHistory,
  onShareFile,
  onShareFolder,
  onCreateDropBox,
  onRename,
  onToggleStar,
  onRestore,
  onDelete,
}: FileListContextMenuProps) {
  const [menuPos, setMenuPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });
  const contextMenuRef = useRef<HTMLDivElement>(null);
  const triggerElRef = useRef<HTMLElement | null>(null);

  const restoreTriggerFocus = useCallback(() => {
    const trigger = triggerElRef.current;
    triggerElRef.current = null;
    if (trigger && trigger.isConnected) {
      trigger.focus();
    }
  }, []);

  // Smart viewport clamping for floating context menu
  useLayoutEffect(() => {
    if (!contextMenu) return;
    const rect = contextMenuRef.current?.getBoundingClientRect();
    const menuW = rect?.width || 216;
    const menuH = rect?.height || 300;
    setMenuPos(
      clampContextMenuPosition(
        contextMenu.x,
        contextMenu.y,
        menuW,
        menuH,
        window.innerWidth,
        window.innerHeight
      )
    );
  }, [contextMenu]);

  // WAI-ARIA role="menu" focus management & outside-click/scroll/resize dismissal
  useEffect(() => {
    if (!contextMenu) return;

    const active = document.activeElement;
    if (contextMenu.triggerEl) {
      triggerElRef.current = contextMenu.triggerEl;
    } else if (active instanceof HTMLElement && !contextMenuRef.current?.contains(active)) {
      triggerElRef.current = active;
    }

    const firstButton = contextMenuRef.current?.querySelector<HTMLButtonElement>(
      'button[role="menuitem"]:not(:disabled)'
    );
    firstButton?.focus();

    const handleMouseDown = (e: MouseEvent) => {
      if (contextMenuRef.current && !contextMenuRef.current.contains(e.target as Node)) {
        triggerElRef.current = null;
        onClose();
      }
    };
    const handleScrollOrResize = () => {
      triggerElRef.current = null;
      onClose();
    };
    const handleMenuKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (e.key === 'Escape' || e.key === 'Tab') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        restoreTriggerFocus();
        return;
      }
      if (
        e.key === 'ArrowDown' ||
        e.key === 'ArrowUp' ||
        e.key === 'Home' ||
        e.key === 'End'
      ) {
        e.preventDefault();
        e.stopPropagation();
        const buttons = contextMenuRef.current?.querySelectorAll<HTMLButtonElement>(
          'button[role="menuitem"]:not(:disabled)'
        );
        if (!buttons || buttons.length === 0) return;
        if (e.key === 'Home') {
          buttons[0]?.focus();
          return;
        }
        if (e.key === 'End') {
          buttons[buttons.length - 1]?.focus();
          return;
        }
        const idx = Array.from(buttons).indexOf(document.activeElement as HTMLButtonElement);
        const nextIdx =
          e.key === 'ArrowDown'
            ? idx < 0 || idx >= buttons.length - 1
              ? 0
              : idx + 1
            : idx <= 0
              ? buttons.length - 1
              : idx - 1;
        buttons[nextIdx]?.focus();
      }
    };

    window.addEventListener('mousedown', handleMouseDown);
    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);
    window.addEventListener('keydown', handleMenuKeyDown);

    return () => {
      window.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
      window.removeEventListener('keydown', handleMenuKeyDown);
    };
  }, [contextMenu, onClose, restoreTriggerFocus]);

  if (!contextMenu) return null;

  const item = contextMenu.item;
  const isFolder = isFolderItem(item);
  const isTrash = mode === 'trash';
  const canMoveOrCopy = canMoveOrCopyItem(item, mode);
  const canCopy = canCopyItem(item, mode);

  return (
    <div
      ref={contextMenuRef}
      className={styles.contextMenu}
      style={{ left: menuPos.left, top: menuPos.top }}
      role="menu"
      aria-label={`Actions for ${item.original_name}`}
      onClick={(e) => e.stopPropagation()}
    >
      {isTrash ? (
        <>
          {!isFolder && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                onPreview(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                {item.is_e2ee ? (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                    <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                  </svg>
                ) : (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                    <circle cx="12" cy="12" r="3" />
                  </svg>
                )}
              </span>
              <span className={styles.menuLabel}>
                {item.is_e2ee ? 'Decrypt in browser' : 'Preview'}
              </span>
            </button>
          )}
          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              onInspect(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="16" x2="12" y2="12" />
                <line x1="12" y1="8" x2="12.01" y2="8" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Inspect</span>
            <kbd className={styles.menuKbd} aria-hidden="true">i</kbd>
          </button>
          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              onRestore(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M4 14h6v6" />
                <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Restore</span>
          </button>
          <div className={styles.menuDivider} role="separator" />
          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={`${styles.menuItem} ${styles.menuDanger}`}
            onClick={() => {
              onClose();
              onDelete(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                <path d="M10 11v6M14 11v6" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Delete permanently</span>
          </button>
        </>
      ) : (
        <>
          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              if (isFolder) {
                onOpenFolder(item);
              } else {
                onPreview(item);
              }
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              {isFolder ? (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                </svg>
              ) : item.is_e2ee ? (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                </svg>
              ) : (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                  <circle cx="12" cy="12" r="3" />
                </svg>
              )}
            </span>
            <span className={styles.menuLabel}>
              {isFolder ? 'Open' : item.is_e2ee ? 'Decrypt in browser' : 'Preview'}
            </span>
            <kbd className={styles.menuKbd} aria-hidden="true">↵</kbd>
          </button>

          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              if (isFolder) {
                onDownloadFolder(item);
              } else {
                onDownloadFile(item);
              }
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                <polyline points="7 10 12 15 17 10" />
                <line x1="12" y1="15" x2="12" y2="3" />
              </svg>
            </span>
            <span className={styles.menuLabel}>{isFolder ? 'Download ZIP' : 'Download'}</span>
          </button>

          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              onInspect(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="16" x2="12" y2="12" />
                <line x1="12" y1="8" x2="12.01" y2="8" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Inspect</span>
            <kbd className={styles.menuKbd} aria-hidden="true">i</kbd>
          </button>

          <div className={styles.menuDivider} role="separator" />

          {canMoveOrCopy && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                onMove(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M5 12h14" />
                  <polyline points="12 5 19 12 12 19" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Move to…</span>
            </button>
          )}

          {canCopy && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                onCopy(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                  <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Copy to…</span>
            </button>
          )}

          {!isFolder && !item.is_e2ee && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                onVersionHistory(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="9" />
                  <polyline points="12 7 12 12 15 14" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Version history</span>
            </button>
          )}

          {(isFolder || !item.is_e2ee) && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                if (isFolder) {
                  onShareFolder(item);
                } else {
                  onShareFile(item);
                }
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
                  <polyline points="15 3 21 3 21 9" />
                  <line x1="10" y1="14" x2="21" y2="3" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Share</span>
            </button>
          )}

          {isFolder && (
            <button
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={styles.menuItem}
              onClick={() => {
                onClose();
                onCreateDropBox(buildFolderPath(item, currentPath));
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
                  <path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Create Drop-Box</span>
            </button>
          )}

          <div className={styles.menuDivider} role="separator" />

          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              onRename(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" />
                <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Rename</span>
            <kbd className={styles.menuKbd} aria-hidden="true">F2</kbd>
          </button>

          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={styles.menuItem}
            onClick={() => {
              onClose();
              onToggleStar(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill={item.is_starred ? 'currentColor' : 'none'}
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
              </svg>
            </span>
            <span className={styles.menuLabel}>{item.is_starred ? 'Unstar' : 'Star'}</span>
          </button>

          <div className={styles.menuDivider} role="separator" />

          <button
            type="button"
            role="menuitem"
              tabIndex={-1}
            className={`${styles.menuItem} ${styles.menuDanger}`}
            onClick={() => {
              onClose();
              onDelete(item);
            }}
          >
            <span className={styles.menuIcon} aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                <path d="M10 11v6M14 11v6" />
              </svg>
            </span>
            <span className={styles.menuLabel}>Delete</span>
            <kbd className={styles.menuKbd} aria-hidden="true">Del</kbd>
          </button>
        </>
      )}
    </div>
  );
}
