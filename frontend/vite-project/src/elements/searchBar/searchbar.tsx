import styles from './searchbar.module.scss'
import { lazy, Suspense, useState, useEffect, useId, useRef, useCallback, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { fileService } from '../../services/fileService'
import { useTheme } from '../../contexts/useTheme'
import { useAuth } from '../../contexts/useAuth'
import { normalizePath } from '../../utils/pathUtils'
import type { FileMetadata } from '../../types/file'

const DuplicatesModal = lazy(() => import('../duplicatesModal/DuplicatesModal'))

interface QuickAction {
    id: string;
    label: string;
    hint: string;
    keywords: string;
    run: () => void;
}

type PaletteEntry =
    | { kind: 'file'; file: FileMetadata }
    | { kind: 'action'; action: QuickAction };

interface SpotlightChip {
    token: string;
    appendSpace: boolean;
    title: string;
}

const SPOTLIGHT_CHIPS: SpotlightChip[] = [
    { token: 'type:pdf', appendSpace: true, title: 'Filter PDF documents' },
    { token: 'type:image', appendSpace: true, title: 'Filter images' },
    { token: '>10mb', appendSpace: true, title: 'Files larger than 10 MB' },
    { token: 'is:e2ee', appendSpace: true, title: 'End-to-end encrypted files' },
    { token: 'is:starred', appendSpace: true, title: 'Starred items' },
    { token: 'in:', appendSpace: false, title: 'Filter inside folder, e.g. in:/Work' },
];

export default function SearchBar() {
    const [isExpanded, setIsExpanded] = useState(false)
    const [query, setQuery] = useState('')
    const [results, setResults] = useState<FileMetadata[]>([])
    const [loading, setLoading] = useState(false)
    const [showDropdown, setShowDropdown] = useState(false)
    const [activeIndex, setActiveIndex] = useState(0)
    const [accountMenuOpen, setAccountMenuOpen] = useState(false)
    const [duplicatesOpen, setDuplicatesOpen] = useState(false)

    const containerRef = useRef<HTMLDivElement>(null)
    const inputRef = useRef<HTMLInputElement>(null)
    const suppressNextFocusOpenRef = useRef(false)
    const accountMenuRef = useRef<HTMLDivElement>(null)
    const accountTriggerRef = useRef<HTMLButtonElement>(null)
    const accountDropdownRef = useRef<HTMLDivElement>(null)
    const accountOpenFocusRef = useRef<'first' | 'last'>('first')
    const listboxId = useId()
    const navigate = useNavigate()
    const { theme, toggleTheme } = useTheme()
    const { user, logout } = useAuth()

    const closePalette = useCallback((restoreInputFocus = false) => {
        setShowDropdown(false)
        setQuery('')
        setResults([])
        setIsExpanded(false)
        setActiveIndex(0)
        if (restoreInputFocus) {
            suppressNextFocusOpenRef.current = true
            inputRef.current?.focus()
        } else {
            inputRef.current?.blur()
        }
    }, [])

    const closeAccountMenu = useCallback((restoreFocus = false) => {
        setAccountMenuOpen(false)
        if (restoreFocus) {
            accountTriggerRef.current?.focus()
        }
    }, [])

    const quickActions = useMemo<QuickAction[]>(() => {
        const actions: QuickAction[] = [
            { id: 'nav-dashboard', label: 'Home', hint: 'Overview & storage', keywords: 'dashboard home overview', run: () => navigate('/dashboard') },
            { id: 'nav-storage', label: 'All files', hint: 'Browse folders & files', keywords: 'storage files folders drive', run: () => navigate('/storage') },
            { id: 'nav-favourites', label: 'Starred', hint: 'Starred items', keywords: 'favourites favorites starred', run: () => navigate('/favourites') },
            { id: 'nav-images', label: 'Photos', hint: 'Photo timeline', keywords: 'images photos gallery pictures', run: () => navigate('/images') },
            { id: 'nav-shared', label: 'Shared', hint: 'Links & Drop-Boxes', keywords: 'shared links public dropbox', run: () => navigate('/shared') },
            { id: 'nav-trash', label: 'Deleted', hint: 'Trash & recovery', keywords: 'trash bin deleted recycle', run: () => navigate('/trash') },
            {
                id: 'action-duplicates',
                label: 'Find duplicates (SHA-256)',
                hint: 'Scan & reclaim duplicate storage',
                keywords: 'duplicates sha256 cleanup bloat storage',
                run: () => setDuplicatesOpen(true),
            },
            { id: 'nav-settings', label: 'Settings', hint: 'Security, 2FA & WebDAV', keywords: 'settings account security 2fa password sessions webdav', run: () => navigate('/settings') },
        ];
        if (user?.role === 'admin') {
            actions.push({
                id: 'nav-admin',
                label: 'Admin Console',
                hint: 'Users, KEK rotation & PQ recovery',
                keywords: 'admin panel users quotas crypto kek janitor',
                run: () => navigate('/admin'),
            });
        }
        actions.push({
            id: 'action-theme',
            label: theme === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme',
            hint: 'Toggle appearance',
            keywords: 'theme dark light mode toggle appearance',
            run: () => toggleTheme(),
        });
        return actions;
    }, [navigate, theme, toggleTheme, user?.role]);

    const filteredActions = useMemo(() => {
        const q = query.trim().toLowerCase();
        if (!q) return quickActions;
        return quickActions.filter(
            (a) => a.label.toLowerCase().includes(q) || a.keywords.includes(q)
        );
    }, [query, quickActions]);

    const visibleResults = useMemo(
        () => (loading ? [] : results),
        [loading, results]
    );

    const activeEntries = useMemo<PaletteEntry[]>(() => {
        if (loading) return [];
        const list: PaletteEntry[] = [];
        visibleResults.forEach((file) => list.push({ kind: 'file', file }));
        filteredActions.forEach((action) => list.push({ kind: 'action', action }));
        return list;
    }, [loading, visibleResults, filteredActions]);

    const queryTokensLower = useMemo(() => {
        return query
            .trim()
            .split(/\s+/)
            .filter(Boolean)
            .map((t) => t.toLowerCase());
    }, [query]);

    const handleChipClick = useCallback((chip: SpotlightChip) => {
        setQuery((prev) => {
            const trimmed = prev.trim();
            const parts = trimmed ? trimmed.split(/\s+/) : [];
            const lowerToken = chip.token.toLowerCase();

            if (chip.token === 'in:') {
                const alreadyEndsWithIn = trimmed.toLowerCase().endsWith('in:');
                if (alreadyEndsWithIn) return prev;
                return trimmed ? `${trimmed} in:` : 'in:';
            }

            const existingIdx = parts.findIndex((p) => p.toLowerCase() === lowerToken);
            if (existingIdx !== -1) {
                const next = parts.filter((_, idx) => idx !== existingIdx).join(' ');
                return next ? `${next} ` : '';
            }

            const filtered = chip.token.startsWith('type:')
                ? parts.filter((p) => !p.toLowerCase().startsWith('type:'))
                : parts;
            const next = [...filtered, chip.token].join(' ');
            return chip.appendSpace ? `${next} ` : next;
        });
        setIsExpanded(true);
        setShowDropdown(true);
        setActiveIndex(0);
        requestAnimationFrame(() => {
            const input = inputRef.current;
            if (input) {
                input.focus();
                const len = input.value.length;
                input.setSelectionRange(len, len);
            }
        });
    }, []);

    useEffect(() => {
        const handleGlobalKeyDown = (e: KeyboardEvent) => {
            if (e.defaultPrevented) return;
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"]')) {
                    return;
                }
                e.preventDefault();
                setAccountMenuOpen(false);
                setIsExpanded(true);
                setShowDropdown(true);
                setActiveIndex(0);
                setTimeout(() => {
                    inputRef.current?.focus();
                    inputRef.current?.select();
                }, 40);
            }
        };
        window.addEventListener('keydown', handleGlobalKeyDown);
        return () => window.removeEventListener('keydown', handleGlobalKeyDown);
    }, []);

    const getAccountMenuItems = useCallback(
        () =>
            Array.from(
                accountDropdownRef.current?.querySelectorAll<HTMLButtonElement>(
                    'button[role="menuitem"]:not(:disabled)'
                ) ?? []
            ),
        []
    );

    const handleAccountMenuKeyNavigation = useCallback(
        (e: KeyboardEvent | React.KeyboardEvent<HTMLDivElement>) => {
            if (e.key === 'Escape' || e.key === 'Tab') {
                e.preventDefault();
                e.stopPropagation();
                closeAccountMenu(true);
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
                const items = getAccountMenuItems();
                if (items.length === 0) return;
                if (e.key === 'Home') {
                    items[0]?.focus();
                    return;
                }
                if (e.key === 'End') {
                    items[items.length - 1]?.focus();
                    return;
                }
                const idx = items.indexOf(document.activeElement as HTMLButtonElement);
                const nextIdx =
                    e.key === 'ArrowDown'
                        ? idx < 0 || idx >= items.length - 1
                            ? 0
                            : idx + 1
                        : idx <= 0
                            ? items.length - 1
                            : idx - 1;
                items[nextIdx]?.focus();
            }
        },
        [closeAccountMenu, getAccountMenuItems]
    );

    // WAI-ARIA role="menu" keyboard focus management for Account menu
    useEffect(() => {
        if (!accountMenuOpen) return;

        const initialItems = getAccountMenuItems();
        if (initialItems.length > 0) {
            if (accountOpenFocusRef.current === 'last') {
                initialItems[initialItems.length - 1]?.focus();
            } else {
                initialItems[0]?.focus();
            }
        }
        accountOpenFocusRef.current = 'first';

        const handleWindowKeyDown = (e: KeyboardEvent) => {
            if (e.defaultPrevented) return;
            handleAccountMenuKeyNavigation(e);
        };

        window.addEventListener('keydown', handleWindowKeyDown);
        return () => window.removeEventListener('keydown', handleWindowKeyDown);
    }, [accountMenuOpen, getAccountMenuItems, handleAccountMenuKeyNavigation]);

    useEffect(() => {
        const trimmed = query.trim();
        if (!trimmed) {
            setResults([])
            setLoading(false)
            return
        }

        const controller = new AbortController();
        setLoading(true);
        const timeoutId = setTimeout(async () => {
            try {
                const files = await fileService.searchFiles(trimmed, 25, controller.signal)
                if (!controller.signal.aborted) {
                    setResults(files)
                    setShowDropdown(true)
                    setActiveIndex(0)
                }
            } catch (error) {
                if (fileService.isAbortError(error) || controller.signal.aborted) {
                    return
                }
                console.error('Search failed:', error)
                setResults([])
            } finally {
                if (!controller.signal.aborted) {
                    setLoading(false)
                }
            }
        }, 220)

        return () => {
            clearTimeout(timeoutId)
            controller.abort()
        }
    }, [query])

    useEffect(() => {
        if (activeIndex >= activeEntries.length) {
            setActiveIndex(0);
        }
    }, [activeEntries.length, activeIndex]);

    useEffect(() => {
        const handleClickOutside = (event: MouseEvent) => {
            const target = event.target as Node;
            if (containerRef.current && !containerRef.current.contains(target)) {
                setShowDropdown(false)
                if (!query) {
                    setIsExpanded(false)
                }
            }
            if (accountMenuRef.current && !accountMenuRef.current.contains(target)) {
                setAccountMenuOpen(false)
            }
        }

        document.addEventListener('mousedown', handleClickOutside)
        return () => document.removeEventListener('mousedown', handleClickOutside)
    }, [query])

    const handleResultClick = useCallback((file: FileMetadata) => {
        if (file.mime_type === 'inode/directory') {
            const parentPath = normalizePath(file.virtual_path || '/');
            const folderPath = normalizePath(
                parentPath === '/'
                    ? `/${file.original_name}/`
                    : `${parentPath}${file.original_name}/`
            );
            navigate(`/storage?path=${encodeURIComponent(folderPath)}`);
            closePalette();
            return;
        }
        const folderPath = normalizePath(file.virtual_path || '/');
        navigate(`/storage?path=${encodeURIComponent(folderPath)}&preview=${encodeURIComponent(file.id)}`)
        closePalette()
    }, [navigate, closePalette])

    const handleActionClick = useCallback((action: QuickAction) => {
        action.run()
        closePalette()
    }, [closePalette])

    const handleContainerKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
        if (e.key === 'Escape' && (isExpanded || showDropdown)) {
            e.preventDefault();
            e.stopPropagation();
            const focusedChildOutsideInput =
                document.activeElement instanceof HTMLElement &&
                document.activeElement !== inputRef.current &&
                Boolean(containerRef.current?.contains(document.activeElement));
            closePalette(focusedChildOutsideInput);
        }
    }

    const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
        if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            closePalette(false);
            return;
        }
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            setIsExpanded(true);
            setShowDropdown(true);
            if (!loading && activeEntries.length > 0) {
                setActiveIndex((prev) => (prev + 1) % activeEntries.length);
            }
            return;
        }
        if (e.key === 'ArrowUp') {
            e.preventDefault();
            setIsExpanded(true);
            setShowDropdown(true);
            if (!loading && activeEntries.length > 0) {
                setActiveIndex((prev) => (prev - 1 + activeEntries.length) % activeEntries.length);
            }
            return;
        }
        if (e.key === 'Enter' && showDropdown && !loading && activeEntries.length > 0) {
            e.preventDefault();
            const chosen = activeEntries[activeIndex] || activeEntries[0];
            if (chosen.kind === 'file') {
                handleResultClick(chosen.file);
            } else {
                handleActionClick(chosen.action);
            }
        }
    }

    const handleAccountTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
        if (accountMenuOpen) return;
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            e.stopPropagation();
            accountOpenFocusRef.current = e.key === 'ArrowUp' ? 'last' : 'first';
            setShowDropdown(false);
            setAccountMenuOpen(true);
        }
    }

    const handleLogout = async () => {
        setAccountMenuOpen(false);
        await logout()
        navigate('/login', { replace: true })
    }

    const getFileBadge = (mimeType: string) => {
        if (mimeType === 'inode/directory') return 'DIR'
        if (mimeType.startsWith('image/')) return 'IMG'
        if (mimeType.startsWith('video/')) return 'VID'
        if (mimeType.startsWith('audio/')) return 'AUD'
        if (mimeType.includes('pdf')) return 'PDF'
        if (mimeType.includes('word') || mimeType.includes('document')) return 'DOC'
        if (mimeType.includes('sheet') || mimeType.includes('excel')) return 'XLS'
        if (mimeType.includes('zip') || mimeType.includes('archive')) return 'ZIP'
        if (mimeType.startsWith('text/')) return 'TXT'
        return 'FILE'
    }

    const formatPath = (path: string) => {
        if (!path || path === '/') return 'Root'
        return path.replace(/^\//, '').replace(/\/$/, '').split('/').pop() || 'Root'
    }

    const userInitials = useMemo(() => {
        const name = user?.username?.trim() || user?.email?.trim() || '';
        if (!name) return '0X';
        return name.slice(0, 2).toUpperCase();
    }, [user]);

    const hasFoldersInResults = useMemo(
        () => visibleResults.some((r) => r.mime_type === 'inode/directory'),
        [visibleResults]
    );
    const hasRegularFilesInResults = useMemo(
        () => visibleResults.some((r) => r.mime_type !== 'inode/directory'),
        [visibleResults]
    );
    const resultsSectionLabel =
        hasFoldersInResults && hasRegularFilesInResults
            ? `Files & Folders (${visibleResults.length})`
            : hasFoldersInResults
                ? `Folders (${visibleResults.length})`
                : `Files (${visibleResults.length})`;

    const isPaletteOpen = showDropdown && isExpanded;

    return (
        <>
            <header className={styles.searchBar}>
                <div
                    ref={containerRef}
                    className={`${styles.searchContainer} ${isExpanded ? styles.expanded : ''}`}
                    onKeyDown={handleContainerKeyDown}
                >
                    <svg
                        className={styles.searchIcon}
                        width="15"
                        height="15"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        aria-hidden="true"
                    >
                        <circle cx="11" cy="11" r="8" />
                        <line x1="21" y1="21" x2="16.65" y2="16.65" />
                    </svg>

                    <input
                        ref={inputRef}
                        className={styles.searchInput}
                        type="text"
                        role="combobox"
                        aria-label="Search files, folders, or quick actions"
                        aria-expanded={isPaletteOpen}
                        aria-controls={isPaletteOpen ? listboxId : undefined}
                        aria-autocomplete="list"
                        aria-activedescendant={
                            isPaletteOpen && !loading && activeEntries[activeIndex]
                                ? `${listboxId}-opt-${activeIndex}`
                                : undefined
                        }
                        placeholder="Search files, folders, or jump to..."
                        value={query}
                        onChange={(e) => {
                            setQuery(e.target.value)
                            setIsExpanded(true)
                            setShowDropdown(true)
                            setActiveIndex(0)
                        }}
                        onClick={() => {
                            setIsExpanded(true)
                            setShowDropdown(true)
                            setAccountMenuOpen(false)
                        }}
                        onFocus={() => {
                            if (suppressNextFocusOpenRef.current) {
                                suppressNextFocusOpenRef.current = false
                                return
                            }
                            setIsExpanded(true)
                            setShowDropdown(true)
                            setAccountMenuOpen(false)
                        }}
                        onBlur={() => {
                            suppressNextFocusOpenRef.current = false
                        }}
                        onKeyDown={handleInputKeyDown}
                    />

                    {isExpanded ? (
                        <kbd className={styles.keycap} aria-hidden="true">ESC</kbd>
                    ) : (
                        <kbd className={styles.keycap} aria-hidden="true">⌘K</kbd>
                    )}

                    {isPaletteOpen && (
                        <div className={styles.resultsDropdown}>
                            <div
                                className={styles.filterStrip}
                                role="group"
                                aria-label="Spotlight search filters"
                            >
                                {SPOTLIGHT_CHIPS.map((chip) => {
                                    const isActive =
                                        chip.token === 'in:'
                                            ? queryTokensLower.some((t) => t.startsWith('in:'))
                                            : queryTokensLower.includes(chip.token.toLowerCase());
                                    return (
                                        <button
                                            key={chip.token}
                                            type="button"
                                            className={`${styles.filterChip} ${isActive ? styles.filterChipActive : ''}`}
                                            title={chip.title}
                                            aria-pressed={isActive}
                                            onMouseDown={(e) => e.preventDefault()}
                                            onClick={() => handleChipClick(chip)}
                                        >
                                            {chip.token}
                                        </button>
                                    );
                                })}
                            </div>

                            {loading && (
                                <div className={styles.loadingState} role="status" aria-live="polite">
                                    <div className={styles.spinner} aria-hidden="true"></div>
                                    <span>Searching...</span>
                                </div>
                            )}

                            {!loading && query.trim() && visibleResults.length === 0 && filteredActions.length === 0 && (
                                <div className={styles.emptyState} role="status" aria-live="polite">
                                    No files or actions found for &ldquo;{query}&rdquo;
                                </div>
                            )}

                            <div
                                id={listboxId}
                                role="listbox"
                                aria-label="Search results and quick actions"
                            >
                                {!loading && visibleResults.length > 0 && (
                                    <div role="group" aria-label={resultsSectionLabel}>
                                        <div className={styles.resultsHeader} aria-hidden="true">
                                            {resultsSectionLabel}
                                        </div>
                                        {visibleResults.map((file, idx) => {
                                            const isFolder = file.mime_type === 'inode/directory';
                                            return (
                                                <div
                                                    key={file.id}
                                                    id={`${listboxId}-opt-${idx}`}
                                                    role="option"
                                                    aria-selected={activeIndex === idx}
                                                    className={`${styles.resultItem} ${activeIndex === idx ? styles.resultItemActive : ''}`}
                                                    onMouseEnter={() => setActiveIndex(idx)}
                                                    onClick={() => handleResultClick(file)}
                                                >
                                                    <span className={`${styles.fileIcon} ${isFolder ? styles.folderIcon : ''}`} aria-hidden="true">
                                                        {isFolder ? (
                                                            <svg
                                                                width="14"
                                                                height="14"
                                                                viewBox="0 0 24 24"
                                                                fill="none"
                                                                stroke="currentColor"
                                                                strokeWidth="2"
                                                                strokeLinecap="round"
                                                                strokeLinejoin="round"
                                                                aria-hidden="true"
                                                            >
                                                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                                                            </svg>
                                                        ) : (
                                                            getFileBadge(file.mime_type)
                                                        )}
                                                    </span>
                                                    <div className={styles.fileInfo}>
                                                        <div className={styles.fileNameRow}>
                                                            <span className={styles.fileName}>{file.original_name}</span>
                                                            {isFolder && <span className={styles.dirBadge}>DIR</span>}
                                                            {file.is_e2ee && <span className={styles.e2eeBadge}>E2EE</span>}
                                                        </div>
                                                        <span className={styles.filePath}>
                                                            {isFolder
                                                                ? `Folder in ${formatPath(file.virtual_path)}`
                                                                : `in ${formatPath(file.virtual_path)} · ${fileService.formatFileSize(file.size)}`}
                                                        </span>
                                                    </div>
                                                </div>
                                            );
                                        })}
                                    </div>
                                )}

                                {!loading && filteredActions.length > 0 && (
                                    <div role="group" aria-label="Quick Actions">
                                        <div className={styles.resultsHeader} aria-hidden="true">
                                            Quick Actions
                                        </div>
                                        {filteredActions.map((action, aIdx) => {
                                            const entryIdx = visibleResults.length + aIdx;
                                            return (
                                                <div
                                                    key={action.id}
                                                    id={`${listboxId}-opt-${entryIdx}`}
                                                    role="option"
                                                    aria-selected={activeIndex === entryIdx}
                                                    className={`${styles.resultItem} ${activeIndex === entryIdx ? styles.resultItemActive : ''}`}
                                                    onMouseEnter={() => setActiveIndex(entryIdx)}
                                                    onClick={() => handleActionClick(action)}
                                                >
                                                    <span className={styles.actionIcon} aria-hidden="true">→</span>
                                                    <div className={styles.fileInfo}>
                                                        <span className={styles.fileName}>{action.label}</span>
                                                        <span className={styles.filePath}>{action.hint}</span>
                                                    </div>
                                                </div>
                                            );
                                        })}
                                    </div>
                                )}
                            </div>
                        </div>
                    )}
                </div>

                <div ref={accountMenuRef} className={styles.accountMenuWrap}>
                    <button
                        ref={accountTriggerRef}
                        type="button"
                        className={`${styles.accountTrigger} ${accountMenuOpen ? styles.accountTriggerOpen : ''}`}
                        onClick={() => {
                            accountOpenFocusRef.current = 'first';
                            setAccountMenuOpen((prev) => !prev);
                            setShowDropdown(false);
                        }}
                        onKeyDown={handleAccountTriggerKeyDown}
                        aria-haspopup="menu"
                        aria-expanded={accountMenuOpen}
                    >
                        <span className={styles.accountAvatar} aria-hidden="true">
                            {userInitials}
                        </span>
                        <span className={styles.accountName}>
                            {user?.username || 'Account'}
                        </span>
                        <svg
                            className={`${styles.accountChevron} ${accountMenuOpen ? styles.accountChevronOpen : ''}`}
                            width="12"
                            height="12"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                            aria-hidden="true"
                        >
                            <polyline points="6 9 12 15 18 9" />
                        </svg>
                    </button>

                    {accountMenuOpen && (
                        <div className={styles.accountDropdown}>
                            {user && (
                                <>
                                    <div className={styles.accountHeader}>
                                        <span className={styles.accountHeaderName}>{user.username}</span>
                                        <span className={styles.accountHeaderEmail}>{user.email}</span>
                                    </div>
                                    <div className={styles.menuDivider} aria-hidden="true" />
                                </>
                            )}

                            <div
                                ref={accountDropdownRef}
                                className={styles.accountMenuList}
                                role="menu"
                                aria-label="Account menu"
                                onKeyDown={handleAccountMenuKeyNavigation}
                            >
                                <button
                                    type="button"
                                    role="menuitem"
                                    tabIndex={-1}
                                    className={styles.menuItem}
                                    onClick={() => {
                                        setAccountMenuOpen(false);
                                        navigate('/settings');
                                    }}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <circle cx="12" cy="12" r="3" />
                                        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
                                    </svg>
                                    <span>Settings</span>
                                </button>

                                <button
                                    type="button"
                                    role="menuitem"
                                    tabIndex={-1}
                                    className={styles.menuItem}
                                    onClick={() => {
                                        setAccountMenuOpen(false);
                                        setDuplicatesOpen(true);
                                    }}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                                    </svg>
                                    <span>Find duplicates</span>
                                </button>

                                {user?.role === 'admin' && (
                                    <button
                                        type="button"
                                        role="menuitem"
                                        tabIndex={-1}
                                        className={styles.menuItem}
                                        onClick={() => {
                                            setAccountMenuOpen(false);
                                            navigate('/admin');
                                        }}
                                    >
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                        </svg>
                                        <span>Admin Console</span>
                                    </button>
                                )}

                                <div className={styles.menuDivider} role="separator" />

                                <button
                                    type="button"
                                    role="menuitem"
                                    tabIndex={-1}
                                    className={`${styles.menuItem} ${styles.menuItemDanger}`}
                                    onClick={handleLogout}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                                        <polyline points="16 17 21 12 16 7" />
                                        <line x1="21" y1="12" x2="9" y2="12" />
                                    </svg>
                                    <span>Log out</span>
                                </button>
                            </div>
                        </div>
                    )}
                </div>
            </header>

            <Suspense fallback={null}>
                {duplicatesOpen && (
                    <DuplicatesModal
                        isOpen={true}
                        onClose={() => setDuplicatesOpen(false)}
                    />
                )}
            </Suspense>
        </>
    )
}