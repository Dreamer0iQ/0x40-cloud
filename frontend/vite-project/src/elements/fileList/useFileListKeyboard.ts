import { useEffect, type RefObject } from 'react';
import type { FileMetadata } from '../../types/file';
import { isFolderItem, type FileListMode } from './fileListHelpers';

export interface UseFileListKeyboardOptions {
  enabled: boolean;
  suppressed: boolean;
  mode: FileListMode;
  allItems: readonly FileMetadata[];
  selectableIdList: readonly string[];
  focusedKey: string | null;
  focusedItem: FileMetadata | null;
  inspectorKey: string | null;
  selectedCount: number;
  containerRef: RefObject<HTMLDivElement | null>;
  getItemKey: (item: FileMetadata) => string;
  onSelectAll: (ids: Set<string>) => void;
  onClearSelection: () => void;
  onSetFocusedKey: (key: string) => void;
  onSetInspectorKey: (key: string | null) => void;
  onOpenFolder: (folder: FileMetadata) => void;
  onPreview: (file: FileMetadata) => void;
  onRenameStart: (item: FileMetadata) => void;
  onToggleInspector: (item: FileMetadata) => void;
  onDelete: (item: FileMetadata) => void;
  onBatchDelete: (action: 'delete' | 'permanent_delete') => void;
}

export function useFileListKeyboard({
  enabled,
  suppressed,
  mode,
  allItems,
  selectableIdList,
  focusedKey,
  focusedItem,
  inspectorKey,
  selectedCount,
  containerRef,
  getItemKey,
  onSelectAll,
  onClearSelection,
  onSetFocusedKey,
  onSetInspectorKey,
  onOpenFolder,
  onPreview,
  onRenameStart,
  onToggleInspector,
  onDelete,
  onBatchDelete,
}: UseFileListKeyboardOptions): void {
  useEffect(() => {
    if (!enabled || allItems.length === 0) return;

    const escapeAttr = (value: string): string => {
      if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
        return CSS.escape(value);
      }
      return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (suppressed) return;

      // Suppress when an external dialog, menu, or listbox (confirm modal, upload modal, account/context menu, Spotlight) is open
      if (
        document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]')
      ) {
        return;
      }

      const target = e.target instanceof HTMLElement ? e.target : null;
      if (target?.closest('[role="menu"], [role="listbox"]')) {
        return;
      }
      const isFileListCheckbox = Boolean(
        target &&
          target.tagName === 'INPUT' &&
          (target as HTMLInputElement).type === 'checkbox' &&
          containerRef.current?.contains(target)
      );

      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        if (isFileListCheckbox && !e.metaKey && !e.ctrlKey && !e.altKey) {
          if (e.key === 'Delete' || e.key === 'Backspace') {
            if (selectedCount > 0) {
              e.preventDefault();
              onBatchDelete(mode === 'trash' ? 'permanent_delete' : 'delete');
            } else if (focusedItem) {
              e.preventDefault();
              onDelete(focusedItem);
            }
          } else if (e.key === 'Escape' && selectedCount > 0) {
            e.preventDefault();
            onClearSelection();
          }
        }
        return;
      }

      // Cmd/Ctrl+A — select all selectable items
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'a') {
        if (selectableIdList.length > 0) {
          e.preventDefault();
          onSelectAll(new Set(selectableIdList));
        }
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === 'Escape') {
        if (inspectorKey) {
          e.preventDefault();
          onSetInspectorKey(null);
        }
        if (selectedCount > 0) {
          e.preventDefault();
          onClearSelection();
        }
        return;
      }

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const curIdx = focusedKey
          ? allItems.findIndex((item) => getItemKey(item) === focusedKey)
          : -1;
        const nextIdx =
          e.key === 'ArrowDown'
            ? curIdx < 0
              ? 0
              : Math.min(allItems.length - 1, curIdx + 1)
            : curIdx < 0
              ? allItems.length - 1
              : Math.max(0, curIdx - 1);
        const nextItem = allItems[nextIdx];
        if (nextItem) {
          const nextKey = getItemKey(nextItem);
          onSetFocusedKey(nextKey);
          if (inspectorKey) {
            onSetInspectorKey(nextKey);
          }
          const el = containerRef.current?.querySelector<HTMLElement>(
            `[data-item-key="${escapeAttr(nextKey)}"]`
          );
          el?.focus({ preventScroll: false });
          el?.scrollIntoView?.({ block: 'nearest' });
        }
        return;
      }

      const isInteractiveTarget =
        target &&
        (target.tagName === 'BUTTON' || target.tagName === 'A' || target.closest('button, a'));
      const isGridItemTrigger = Boolean(target?.hasAttribute('data-item-key'));

      if ((e.key === 'Enter' || e.key === ' ') && focusedItem && !isInteractiveTarget) {
        e.preventDefault();
        if (isFolderItem(focusedItem)) {
          if (mode === 'trash') {
            onToggleInspector(focusedItem);
          } else {
            onOpenFolder(focusedItem);
          }
        } else {
          onPreview(focusedItem);
        }
        return;
      }

      if (e.key === 'F2' && focusedItem && mode !== 'trash') {
        e.preventDefault();
        onRenameStart(focusedItem);
        return;
      }

      if (e.key.toLowerCase() === 'i') {
        if (focusedItem) {
          e.preventDefault();
          onToggleInspector(focusedItem);
        } else if (inspectorKey) {
          e.preventDefault();
          onSetInspectorKey(null);
        }
        return;
      }

      if (
        (e.key === 'Delete' || e.key === 'Backspace') &&
        (!isInteractiveTarget || isGridItemTrigger)
      ) {
        if (selectedCount > 0) {
          e.preventDefault();
          onBatchDelete(mode === 'trash' ? 'permanent_delete' : 'delete');
        } else if (focusedItem) {
          e.preventDefault();
          onDelete(focusedItem);
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [
    enabled,
    suppressed,
    mode,
    allItems,
    selectableIdList,
    focusedKey,
    focusedItem,
    inspectorKey,
    selectedCount,
    containerRef,
    getItemKey,
    onSelectAll,
    onClearSelection,
    onSetFocusedKey,
    onSetInspectorKey,
    onOpenFolder,
    onPreview,
    onRenameStart,
    onToggleInspector,
    onDelete,
    onBatchDelete,
  ]);
}
