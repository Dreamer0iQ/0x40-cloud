import { useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { fileService } from '../../services/fileService';
import { getPathParts, normalizePath } from '../../utils/pathUtils';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import styles from './moveCopyModal.module.scss';

export interface MoveCopyModalProps {
  isOpen: boolean;
  mode: 'move' | 'copy';
  itemCount: number;
  itemLabel?: string;
  currentPath: string;
  onClose: () => void;
  onConfirm: (targetPath: string) => Promise<void>;
}

interface FolderNode {
  name: string;
  path: string;
}

interface VisibleTreeNode {
  node: FolderNode;
  parentPath: string | null;
}

function escapeAttrValue(value: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
    return CSS.escape(value);
  }
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function SolidFolderIcon() {
  return (
    <span className={styles.folderIcon} aria-hidden="true">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
        <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
      </svg>
    </span>
  );
}

const ROOT_NODE: FolderNode = { name: 'Home', path: '/' };

export function MoveCopyModal({
  isOpen,
  mode,
  itemCount,
  itemLabel,
  currentPath,
  onClose,
  onConfirm,
}: MoveCopyModalProps) {
  const normalizedCurrent = normalizePath(currentPath);
  const [selectedPath, setSelectedPath] = useState<string>(normalizedCurrent);
  const [focusedPath, setFocusedPath] = useState<string>(normalizedCurrent);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set(['/']));
  const [childrenMap, setChildrenMap] = useState<Record<string, FolderNode[]>>({});
  const [loadingPaths, setLoadingPaths] = useState<Set<string>>(() => new Set());
  const [errorPaths, setErrorPaths] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const generationRef = useRef(0);
  const modalRef = useRef<HTMLDivElement>(null);
  const treeRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const treeId = useId();

  const loadFolderChildren = useCallback(async (path: string, generation: number) => {
    const normalized = normalizePath(path);
    setLoadingPaths((prev) => {
      const next = new Set(prev);
      next.add(normalized);
      return next;
    });
    setErrorPaths((prev) => {
      if (!(normalized in prev)) return prev;
      const next = { ...prev };
      delete next[normalized];
      return next;
    });

    try {
      const items = await fileService.getFilesByPath(normalized);
      if (generationRef.current !== generation) return;

      const uniqueFolders = new Map<string, FolderNode>();
      for (const item of items) {
        if (item.mime_type === 'inode/directory') {
          const childPath = normalizePath(
            normalized === '/' ? `/${item.original_name}/` : `${normalized}${item.original_name}/`
          );
          if (!uniqueFolders.has(childPath)) {
            uniqueFolders.set(childPath, {
              name: item.original_name,
              path: childPath,
            });
          }
        }
      }

      const sorted = Array.from(uniqueFolders.values()).sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })
      );

      setChildrenMap((prev) => ({
        ...prev,
        [normalized]: sorted,
      }));
    } catch (err: unknown) {
      if (generationRef.current !== generation) return;
      const msg =
        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
        'Failed to load folders';
      setErrorPaths((prev) => ({ ...prev, [normalized]: msg }));
    } finally {
      if (generationRef.current === generation) {
        setLoadingPaths((prev) => {
          const next = new Set(prev);
          next.delete(normalized);
          return next;
        });
      }
    }
  }, []);

  useEffect(() => {
    if (!isOpen) {
      generationRef.current += 1;
      setSubmitting(false);
      setSubmitError(null);
      return;
    }

    const gen = generationRef.current + 1;
    generationRef.current = gen;

    const initialParts = getPathParts(normalizedCurrent);
    const initialExpanded = new Set<string>(['/']);
    for (const part of initialParts) {
      initialExpanded.add(part.path);
    }

    setSelectedPath(normalizedCurrent);
    setFocusedPath(normalizedCurrent);
    setExpandedPaths(initialExpanded);
    setChildrenMap({});
    setLoadingPaths(new Set());
    setErrorPaths({});
    setSubmitError(null);
    setSubmitting(false);

    for (const pathToLoad of initialExpanded) {
      void loadFolderChildren(pathToLoad, gen);
    }
  }, [isOpen, normalizedCurrent, loadFolderChildren]);

  useDialogA11y({
    isOpen,
    containerRef: modalRef,
    onClose,
    closeOnEscape: !submitting,
  });

  // Flattened DFS order of all currently visible treeitems for keyboard navigation.
  const visibleNodes = useMemo<VisibleTreeNode[]>(() => {
    const out: VisibleTreeNode[] = [];
    const walk = (node: FolderNode, parentPath: string | null) => {
      out.push({ node, parentPath });
      if (expandedPaths.has(node.path)) {
        const children = childrenMap[node.path];
        if (children) {
          for (const child of children) {
            walk(child, node.path);
          }
        }
      }
    };
    walk(ROOT_NODE, null);
    return out;
  }, [expandedPaths, childrenMap]);

  const activeFocusPath = useMemo(() => {
    if (visibleNodes.some((entry) => entry.node.path === focusedPath)) {
      return focusedPath;
    }
    return visibleNodes[0]?.node.path ?? '/';
  }, [visibleNodes, focusedPath]);

  const focusTreePath = useCallback((targetPath: string) => {
    setFocusedPath(targetPath);
    const el = treeRef.current?.querySelector<HTMLElement>(
      `[data-tree-path="${escapeAttrValue(targetPath)}"]`
    );
    el?.focus({ preventScroll: false });
    el?.scrollIntoView?.({ block: 'nearest' });
  }, []);

  if (!isOpen) return null;

  const toggleExpand = (path: string) => {
    const normalized = normalizePath(path);
    const isCurrentlyExpanded = expandedPaths.has(normalized);

    if (isCurrentlyExpanded) {
      setExpandedPaths((prev) => {
        const next = new Set(prev);
        next.delete(normalized);
        return next;
      });
      return;
    }

    setExpandedPaths((prev) => {
      const next = new Set(prev);
      next.add(normalized);
      return next;
    });

    if (!(normalized in childrenMap) && !loadingPaths.has(normalized)) {
      void loadFolderChildren(normalized, generationRef.current);
    }
  };

  const handleTreeItemKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    node: FolderNode,
    parentPath: string | null
  ) => {
    // Only handle key events targeting this exact treeitem (ignore bubbled child events)
    if (e.target !== e.currentTarget) return;

    const isExpanded = expandedPaths.has(node.path);
    const loadedChildren = childrenMap[node.path];
    const hasLoadedEmpty = loadedChildren !== undefined && loadedChildren.length === 0;

    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      e.stopPropagation();
      setSelectedPath(node.path);
      setFocusedPath(node.path);
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      e.stopPropagation();
      const idx = visibleNodes.findIndex((entry) => entry.node.path === node.path);
      if (idx >= 0 && idx + 1 < visibleNodes.length) {
        focusTreePath(visibleNodes[idx + 1].node.path);
      }
      return;
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault();
      e.stopPropagation();
      const idx = visibleNodes.findIndex((entry) => entry.node.path === node.path);
      if (idx > 0) {
        focusTreePath(visibleNodes[idx - 1].node.path);
      }
      return;
    }

    if (e.key === 'ArrowRight') {
      e.preventDefault();
      e.stopPropagation();
      if (hasLoadedEmpty) return;
      if (!isExpanded) {
        toggleExpand(node.path);
      } else if (loadedChildren && loadedChildren.length > 0) {
        focusTreePath(loadedChildren[0].path);
      }
      return;
    }

    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      e.stopPropagation();
      if (isExpanded && !hasLoadedEmpty) {
        toggleExpand(node.path);
      } else if (parentPath !== null) {
        focusTreePath(parentPath);
      }
      return;
    }

    if (e.key === 'Home') {
      e.preventDefault();
      e.stopPropagation();
      if (visibleNodes.length > 0) {
        focusTreePath(visibleNodes[0].node.path);
      }
      return;
    }

    if (e.key === 'End') {
      e.preventDefault();
      e.stopPropagation();
      if (visibleNodes.length > 0) {
        focusTreePath(visibleNodes[visibleNodes.length - 1].node.path);
      }
    }
  };

  const handleConfirm = async () => {
    if (submitting) return;
    try {
      setSubmitting(true);
      setSubmitError(null);
      await onConfirm(selectedPath);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
        (err instanceof Error ? err.message : `Failed to ${mode} item${itemCount === 1 ? '' : 's'}`);
      setSubmitError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const renderNode = (
    node: FolderNode,
    depth: number,
    parentPath: string | null,
    nodeIdSuffix: string,
    isRoot = false
  ) => {
    const isExpanded = expandedPaths.has(node.path);
    const isLoading = loadingPaths.has(node.path);
    const isSelected = selectedPath === node.path;
    const isCurrent = normalizedCurrent === node.path;
    const isFocusable = activeFocusPath === node.path;
    const loadedChildren = childrenMap[node.path];
    const hasLoadedEmpty = loadedChildren !== undefined && loadedChildren.length === 0;
    const hasVisibleChildren = Boolean(isExpanded && loadedChildren && loadedChildren.length > 0);
    const labelId = `${treeId}-label-${nodeIdSuffix}`;
    const currentId = `${treeId}-current-${nodeIdSuffix}`;
    const groupId = `${treeId}-group-${nodeIdSuffix}`;

    return (
      <div key={node.path} role="none">
        <div
          role="treeitem"
          data-tree-path={node.path}
          tabIndex={isFocusable ? 0 : -1}
          aria-labelledby={isCurrent ? `${labelId} ${currentId}` : labelId}
          aria-expanded={hasLoadedEmpty ? undefined : isExpanded}
          aria-owns={hasVisibleChildren ? groupId : undefined}
          aria-selected={isSelected}
          aria-level={depth + 1}
          className={styles.treeItem}
          onFocus={(e) => {
            if (e.target === e.currentTarget) {
              setFocusedPath(node.path);
            }
          }}
          onKeyDown={(e) => handleTreeItemKeyDown(e, node, parentPath)}
        >
          <div
            className={`${styles.treeNodeRow} ${isSelected ? styles.selected : ''}`}
            style={{ paddingLeft: `${12 + depth * 18}px` }}
            onClick={(e) => {
              e.stopPropagation();
              setSelectedPath(node.path);
              focusTreePath(node.path);
            }}
            onDoubleClick={(e) => {
              e.stopPropagation();
              if (!hasLoadedEmpty) {
                toggleExpand(node.path);
              }
            }}
          >
            <span
              className={styles.expandBtn}
              aria-hidden="true"
              onClick={(e) => {
                e.stopPropagation();
                if (!hasLoadedEmpty) {
                  toggleExpand(node.path);
                }
              }}
            >
              {isLoading ? (
                <span className={styles.spinner} />
              ) : (
                <svg
                  width="13"
                  height="13"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  className={`${styles.chevron} ${isExpanded && !hasLoadedEmpty ? styles.expanded : ''} ${hasLoadedEmpty ? styles.chevronDim : ''}`}
                >
                  <polyline points="9 18 15 12 9 6" />
                </svg>
              )}
            </span>

            <SolidFolderIcon />

            <span id={labelId} className={styles.nodeLabel} title={node.path}>
              {node.name}
              {isRoot && (
                <>
                  {' '}
                  <span className={styles.rootHint}>(/)</span>
                </>
              )}
            </span>
            {isCurrent && (
              <>
                {' '}
                <span id={currentId} className={styles.currentPill}>
                  Current
                </span>
              </>
            )}

            {isSelected && (
              <span className={styles.selectedCheck} aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="20 6 9 17 4 12" />
                </svg>
              </span>
            )}
          </div>
        </div>

        {hasVisibleChildren && loadedChildren && (
          <div id={groupId} role="group">
            {loadedChildren.map((child, idx) =>
              renderNode(child, depth + 1, node.path, `${nodeIdSuffix}-${idx}`, false)
            )}
          </div>
        )}
      </div>
    );
  };

  const failedEntries = Object.entries(errorPaths);
  const isAnyLoading = loadingPaths.size > 0;

  const verb = mode === 'move' ? 'Move' : 'Copy';
  const countText = itemCount === 1 ? '1 item' : `${itemCount} items`;
  const heading = itemLabel && itemCount === 1 ? `${verb} item` : `${verb} ${countText}`;
  const subtitle = itemLabel
    ? itemLabel
    : `Choose a destination folder for ${countText}`;
  const ctaLabel = submitting
    ? mode === 'move'
      ? 'Moving…'
      : 'Copying…'
    : mode === 'move'
      ? 'Move here'
      : 'Copy here';

  return (
    <div
      className={styles.overlay}
      onClick={() => {
        if (!submitting) onClose();
      }}
      role="presentation"
    >
      <div
        ref={modalRef}
        className={styles.modal}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
      >
        <div className={styles.header}>
          <div className={styles.titleWrap}>
            <h2 id={titleId}>{heading}</h2>
            <p className={styles.subtitle} title={subtitle}>
              {subtitle}
            </p>
          </div>
          <button
            type="button"
            className={styles.closeBtn}
            onClick={onClose}
            disabled={submitting}
            aria-label="Close"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </div>

        <div className={styles.treeSectionHeader}>
          <span>Folders</span>
          <span>{isAnyLoading ? 'Loading…' : 'Arrows to navigate · Enter to select'}</span>
        </div>

        <div
          ref={treeRef}
          className={styles.treeArea}
          role="tree"
          aria-label="Destination folder tree"
        >
          {renderNode(ROOT_NODE, 0, null, '0', true)}
        </div>

        {failedEntries.length > 0 && (
          <div className={styles.nodeErrorRow} role="alert">
            <span>
              Failed to load {failedEntries[0][0]}: {failedEntries[0][1]}
            </span>
            <button
              type="button"
              className={styles.inlineRetryBtn}
              onClick={() => void loadFolderChildren(failedEntries[0][0], generationRef.current)}
            >
              Retry
            </button>
          </div>
        )}

        <div className={styles.destinationBar}>
          <span className={styles.destinationLabel}>Destination</span>
          <code className={styles.destinationPath} title={selectedPath}>
            {selectedPath}
          </code>
        </div>

        {submitError && (
          <div className={styles.errorBanner} role="alert">
            {submitError}
          </div>
        )}

        <div className={styles.footer}>
          <button
            type="button"
            className={styles.cancelBtn}
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className={styles.confirmBtn}
            onClick={() => void handleConfirm()}
            disabled={submitting}
          >
            {ctaLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export default MoveCopyModal;
