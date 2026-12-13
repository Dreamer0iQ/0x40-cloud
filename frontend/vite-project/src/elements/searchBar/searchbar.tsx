import styles from './searchbar.module.scss'
import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { fileService } from '../../services/fileService'
import { authService, USER_UPDATED_EVENT } from '../../services/authService'
import { useTheme } from '../../contexts/ThemeContext'
import type { FileMetadata } from '../../types/file'
import type { User } from '../../types/auth'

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

export default function SearchBar() {
    const [isExpanded, setIsExpanded] = useState(false)
    const [query, setQuery] = useState('')
    const [results, setResults] = useState<FileMetadata[]>([])
    const [loading, setLoading] = useState(false)
    const [showDropdown, setShowDropdown] = useState(false)
    const [activeIndex, setActiveIndex] = useState(0)
    const [user, setUser] = useState<User | null>(() => authService.getCachedUser())
    const containerRef = useRef<HTMLDivElement>(null)
    const inputRef = useRef<HTMLInputElement>(null)
    const navigate = useNavigate()
    const { theme, toggleTheme } = useTheme()

    useEffect(() => {
        const onUserUpdated = (e: Event) => {
            const customEvent = e as CustomEvent<User | null>;
            setUser(customEvent.detail ?? authService.getCachedUser());
        };
        window.addEventListener(USER_UPDATED_EVENT, onUserUpdated);
        return () => window.removeEventListener(USER_UPDATED_EVENT, onUserUpdated);
    }, []);

    const closePalette = useCallback(() => {
        setShowDropdown(false)
        setQuery('')
        setResults([])
        setIsExpanded(false)
        setActiveIndex(0)
        inputRef.current?.blur()
    }, [])

    const quickActions = useMemo<QuickAction[]>(() => {
        const actions: QuickAction[] = [
            { id: 'nav-dashboard', label: 'Home', hint: 'Overview & storage', keywords: 'dashboard home overview', run: () => navigate('/dashboard') },
            { id: 'nav-storage', label: 'All files', hint: 'Browse folders & files', keywords: 'storage files folders drive', run: () => navigate('/storage') },
            { id: 'nav-favourites', label: 'Starred', hint: 'Starred items', keywords: 'favourites favorites starred', run: () => navigate('/favourites') },
            { id: 'nav-images', label: 'Photos', hint: 'Photo timeline', keywords: 'images photos gallery pictures', run: () => navigate('/images') },
            { id: 'nav-shared', label: 'Shared', hint: 'Links & Drop-Boxes', keywords: 'shared links public dropbox', run: () => navigate('/shared') },
            { id: 'nav-trash', label: 'Deleted', hint: 'Trash & recovery', keywords: 'trash bin deleted recycle', run: () => navigate('/trash') },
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

    const entries = useMemo<PaletteEntry[]>(() => {
        const list: PaletteEntry[] = [];
        results.forEach((file) => list.push({ kind: 'file', file }));
        filteredActions.forEach((action) => list.push({ kind: 'action', action }));
        return list;
    }, [results, filteredActions]);

    useEffect(() => {
        const handleGlobalKeyDown = (e: KeyboardEvent) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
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

    useEffect(() => {
        if (!query.trim()) {
            setResults([])
            setLoading(false)
            return
        }

        const timeoutId = setTimeout(async () => {
            setLoading(true)
            try {
                const files = await fileService.searchFiles(query, 10)
                setResults(files)
                setShowDropdown(true)
                setActiveIndex(0)
            } catch (error) {
                console.error('Search failed:', error)
                setResults([])
            } finally {
                setLoading(false)
            }
        }, 250)

        return () => clearTimeout(timeoutId)
    }, [query])

    useEffect(() => {
        if (activeIndex >= entries.length) {
            setActiveIndex(0);
        }
    }, [entries.length, activeIndex]);

    useEffect(() => {
        const handleClickOutside = (event: MouseEvent) => {
            if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
                setShowDropdown(false)
                if (!query) {
                    setIsExpanded(false)
                }
            }
        }

        document.addEventListener('mousedown', handleClickOutside)
        return () => document.removeEventListener('mousedown', handleClickOutside)
    }, [query])

    const handleResultClick = useCallback((file: FileMetadata) => {
        const folderPath = file.virtual_path || '/'
        navigate(`/storage?path=${encodeURIComponent(folderPath)}&preview=${file.id}`)
        closePalette()
    }, [navigate, closePalette])

    const handleActionClick = useCallback((action: QuickAction) => {
        action.run()
        closePalette()
    }, [closePalette])

    const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
        if (e.key === 'Escape') {
            e.preventDefault();
            closePalette();
            return;
        }
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            setShowDropdown(true);
            if (entries.length > 0) {
                setActiveIndex((prev) => (prev + 1) % entries.length);
            }
            return;
        }
        if (e.key === 'ArrowUp') {
            e.preventDefault();
            setShowDropdown(true);
            if (entries.length > 0) {
                setActiveIndex((prev) => (prev - 1 + entries.length) % entries.length);
            }
            return;
        }
        if (e.key === 'Enter' && showDropdown && entries.length > 0) {
            e.preventDefault();
            const chosen = entries[activeIndex] || entries[0];
            if (chosen.kind === 'file') {
                handleResultClick(chosen.file);
            } else {
                handleActionClick(chosen.action);
            }
        }
    }

    const handleLogout = async () => {
        await authService.logout()
        window.location.href = '/login'
    }

    const getFileBadge = (mimeType: string) => {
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

    return (
        <header className={styles.searchBar}>
            <div
                ref={containerRef}
                className={`${styles.searchContainer} ${isExpanded ? styles.expanded : ''}`}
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
                >
                    <circle cx="11" cy="11" r="8" />
                    <line x1="21" y1="21" x2="16.65" y2="16.65" />
                </svg>

                <input
                    ref={inputRef}
                    className={styles.searchInput}
                    type="text"
                    placeholder="Search files, folders, or jump to..."
                    value={query}
                    onChange={(e) => {
                        setQuery(e.target.value)
                        setShowDropdown(true)
                        setActiveIndex(0)
                    }}
                    onFocus={() => {
                        setIsExpanded(true)
                        setShowDropdown(true)
                    }}
                    onKeyDown={handleInputKeyDown}
                />

                {isExpanded ? (
                    <kbd className={styles.keycap}>ESC</kbd>
                ) : (
                    <kbd className={styles.keycap}>⌘K</kbd>
                )}

                {showDropdown && isExpanded && (
                    <div className={styles.resultsDropdown}>
                        {loading && (
                            <div className={styles.loadingState}>
                                <div className={styles.spinner}></div>
                                <span>Searching...</span>
                            </div>
                        )}

                        {!loading && results.length > 0 && (
                            <>
                                <div className={styles.resultsHeader}>
                                    Files ({results.length})
                                </div>
                                {results.map((file, idx) => (
                                    <div
                                        key={file.id}
                                        className={`${styles.resultItem} ${activeIndex === idx ? styles.resultItemActive : ''}`}
                                        onMouseEnter={() => setActiveIndex(idx)}
                                        onClick={() => handleResultClick(file)}
                                    >
                                        <span className={styles.fileIcon}>
                                            {getFileBadge(file.mime_type)}
                                        </span>
                                        <div className={styles.fileInfo}>
                                            <span className={styles.fileName}>{file.original_name}</span>
                                            <span className={styles.filePath}>
                                                in {formatPath(file.virtual_path)} · {fileService.formatFileSize(file.size)}
                                            </span>
                                        </div>
                                    </div>
                                ))}
                            </>
                        )}

                        {!loading && query.trim() && results.length === 0 && filteredActions.length === 0 && (
                            <div className={styles.emptyState}>
                                No files or actions found for &ldquo;{query}&rdquo;
                            </div>
                        )}

                        {filteredActions.length > 0 && (
                            <>
                                <div className={styles.resultsHeader}>
                                    Quick Actions
                                </div>
                                {filteredActions.map((action, aIdx) => {
                                    const entryIdx = results.length + aIdx;
                                    return (
                                        <div
                                            key={action.id}
                                            className={`${styles.resultItem} ${activeIndex === entryIdx ? styles.resultItemActive : ''}`}
                                            onMouseEnter={() => setActiveIndex(entryIdx)}
                                            onClick={() => handleActionClick(action)}
                                        >
                                            <span className={styles.actionIcon}>→</span>
                                            <div className={styles.fileInfo}>
                                                <span className={styles.fileName}>{action.label}</span>
                                                <span className={styles.filePath}>{action.hint}</span>
                                            </div>
                                        </div>
                                    );
                                })}
                            </>
                        )}
                    </div>
                )}
            </div>

            <button className={styles.logoutButton} onClick={handleLogout}>
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                    <polyline points="16 17 21 12 16 7" />
                    <line x1="21" y1="12" x2="9" y2="12" />
                </svg>
                <span>Log out</span>
            </button>
        </header>
    )
}