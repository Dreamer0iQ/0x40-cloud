import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { fileService } from '../../services/fileService';
import { getPathParts, normalizePath } from '../../utils/pathUtils';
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

function SolidFolderIcon() {
  return (
    <span className={styles.folderIcon} aria-hidden="true">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
        <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
      </svg>
    </span>
  );
}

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
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set(['/']));
  const [childrenMap, setChildrenMap] = useState<Record<string, FolderNode[]>>({});
  const [loadingPaths, setLoadingPaths] = useState<Set<string>>(() => new Set());
  const [errorPaths, setErrorPaths] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const generationRef = useRef(0);
  const titleId = useId();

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

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, submitting, onClose]);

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

  const renderNode = (node: FolderNode, depth: number, isRoot: boolean = false) => {
    const isExpanded = expandedPaths.has(node.path);
    const isLoading = loadingPaths.has(node.path);
    const isSelected = selectedPath === node.path;
    const isCurrent = normalizedCurrent === node.path;
    const loadedChildren = childrenMap[node.path];
    const nodeError = errorPaths[node.path];
    const hasLoadedEmpty = loadedChildren !== undefined && loadedChildren.length === 0;

    return (
      <div key={node.path} role="treeitem" aria-expanded={isExpanded} aria-selected={isSelected}>
        <div
          className={`${styles.treeNodeRow} ${isSelected ? styles.selected : ''}`}
          style={{ paddingLeft: `${12 + depth * 18}px` }}
          onClick={() => setSelectedPath(node.path)}
          onDoubleClick={() => toggleExpand(node.path)}
        >
          <button
            type="button"
            className={styles.expandBtn}
            onClick={(e) => {
              e.stopPropagation();
              toggleExpand(node.path);
            }}
            aria-label={isExpanded ? `Collapse ${node.name}` : `Expand ${node.name}`}
          >
            {isLoading ? (
              <span className={styles.spinner} aria-hidden="true" />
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
                className={`${styles.chevron} ${isExpanded ? styles.expanded : ''} ${hasLoadedEmpty ? styles.chevronDim : ''}`}
              >
                <polyline points="9 18 15 12 9 6" />
              </svg>
            )}
          </button>

          <SolidFolderIcon />

          <span className={styles.nodeLabel} title={node.path}>
            {node.name}
            {isRoot && <span className={styles.rootHint}>(/)</span>}
          </span>

          {isCurrent && <span className={styles.currentPill}>Current</span>}

          {isSelected && (
            <span className={styles.selectedCheck} aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="20 6 9 17 4 12" />
              </svg>
            </span>
          )}
        </div>

        {isExpanded && (
          <div role="group">
            {isLoading && loadedChildren === undefined && (
              <div
                className={styles.nodeHintRow}
                style={{ paddingLeft: `${12 + (depth + 1) * 18 + 28}px` }}
              >
                Loading subfolders…
              </div>
            )}

            {nodeError && (
              <div
                className={styles.nodeErrorRow}
                style={{ paddingLeft: `${12 + (depth + 1) * 18 + 28}px` }}
              >
                <span>{nodeError}</span>
                <button
                  type="button"
                  className={styles.inlineRetryBtn}
                  onClick={() => void loadFolderChildren(node.path, generationRef.current)}
                >
                  Retry
                </button>
              </div>
            )}

            {!isLoading && !nodeError && hasLoadedEmpty && (
              <div
                className={styles.nodeHintRow}
                style={{ paddingLeft: `${12 + (depth + 1) * 18 + 28}px` }}
              >
                No subfolders
              </div>
            )}

            {loadedChildren &&
              loadedChildren.map((child) => renderNode(child, depth + 1, false))}
          </div>
        )}
      </div>
    );
  };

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
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </div>

        <div className={styles.treeSectionHeader}>
          <span>Folders</span>
          <span>Click to select</span>
        </div>

        <div className={styles.treeArea} role="tree" aria-label="Destination folder tree">
          {renderNode({ name: 'Home', path: '/' }, 0, true)}
        </div>

        <div className={styles.destinationBar}>
          <span className={styles.destinationLabel}>Destination</span>
          <code className={styles.destinationPath} title={selectedPath}>
            {selectedPath}
          </code>
        </div>

        {submitError && <div className={styles.errorBanner}>{submitError}</div>}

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
