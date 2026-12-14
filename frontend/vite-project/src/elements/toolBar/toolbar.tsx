import styles from './toolbar.module.scss'
import { useEffect, useId, useState, type ReactNode } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import Logo from '../Logo/Logo'
import { useTheme } from '../../contexts/useTheme'
import { useAuth } from '../../contexts/useAuth'
import { fileService } from '../../services/fileService'
import {
    getCachedStorageStats,
    getSharedStorageStats,
    subscribeStorageStats,
} from '../../utils/storageEvents'
import type { StorageStats } from '../../types/file'

interface ToolBarProps {
    children?: ReactNode
}

export default function ToolBar({ children }: ToolBarProps) {
    const navigate = useNavigate();
    const location = useLocation();
    const { theme, toggleTheme } = useTheme();
    const { user } = useAuth();
    const [storage, setStorage] = useState<StorageStats | null>(() => getCachedStorageStats());
    const workspaceLabelId = useId();

    useEffect(() => {
        let active = true;
        const unsubscribe = subscribeStorageStats((data) => {
            if (active) setStorage(data);
        });

        void getSharedStorageStats()
            .then((data) => {
                if (active) setStorage(data);
            })
            .catch(() => {});

        return () => {
            active = false;
            unsubscribe();
        };
    }, []);

    const isActive = (path: string) => {
        if (path === '/storage') {
            return location.pathname === '/storage' || location.pathname.startsWith('/storage');
        }
        return location.pathname === path;
    };

    const isAdmin = user?.role === 'admin';
    const usagePercent = storage
        ? Math.min(100, (storage.total_used / (storage.limit || 10 * 1024 * 1024 * 1024)) * 100)
        : 0;
    const backendTag = storage?.storage_backend
        ? storage.storage_backend.toLowerCase() === 's3'
            ? 'S3'
            : 'Local'
        : null;

    return (
        <>
            <aside className={styles.toolbar} aria-label="Primary navigation">
                <button
                    type="button"
                    className={styles.brand}
                    onClick={() => navigate('/dashboard')}
                    title="0x40 Cloud"
                    aria-label="0x40 Cloud home"
                >
                    <Logo width={22} height={22} />
                    <span className={styles.brandName}>0x40 Cloud</span>
                </button>

                <div className={styles.scrollArea}>
                    <nav className={styles.navList} aria-label="Main sections">
                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/dashboard') ? styles.active : ''}`}
                            onClick={() => navigate('/dashboard')}
                            title="Home"
                            aria-label="Home"
                            aria-current={isActive('/dashboard') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5.5v-6.5h-5V21H4a1 1 0 0 1-1-1v-9.5z" />
                            </svg>
                            <span>Home</span>
                        </button>

                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/storage') ? styles.active : ''}`}
                            onClick={() => navigate('/storage')}
                            title="All files"
                            aria-label="All files"
                            aria-current={isActive('/storage') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" />
                            </svg>
                            <span>All files</span>
                        </button>

                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/favourites') ? styles.active : ''}`}
                            onClick={() => navigate('/favourites')}
                            title="Starred"
                            aria-label="Starred"
                            aria-current={isActive('/favourites') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                            </svg>
                            <span>Starred</span>
                        </button>

                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/images') ? styles.active : ''}`}
                            onClick={() => navigate('/images')}
                            title="Photos"
                            aria-label="Photos"
                            aria-current={isActive('/images') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                                <circle cx="8.5" cy="8.5" r="1.5" />
                                <polyline points="21 15 16 10 5 21" />
                            </svg>
                            <span>Photos</span>
                        </button>

                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/shared') ? styles.active : ''}`}
                            onClick={() => navigate('/shared')}
                            title="Shared & Drop-Box"
                            aria-label="Shared"
                            aria-current={isActive('/shared') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
                                <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
                            </svg>
                            <span>Shared</span>
                        </button>

                        <button
                            type="button"
                            className={`${styles.navItem} ${isActive('/trash') ? styles.active : ''}`}
                            onClick={() => navigate('/trash')}
                            title="Deleted files"
                            aria-label="Deleted files"
                            aria-current={isActive('/trash') ? 'page' : undefined}
                        >
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polyline points="3 6 5 6 21 6" />
                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                            </svg>
                            <span>Deleted</span>
                        </button>
                    </nav>

                    <div className={styles.navGroup}>
                        <div className={styles.sectionLabel} id={workspaceLabelId}>Workspace</div>
                        <nav className={styles.navList} aria-labelledby={workspaceLabelId}>
                            {isAdmin && (
                                <button
                                    type="button"
                                    className={`${styles.navItem} ${isActive('/admin') ? styles.active : ''}`}
                                    onClick={() => navigate('/admin')}
                                    title="Admin Console"
                                    aria-label="Admin Console"
                                    aria-current={isActive('/admin') ? 'page' : undefined}
                                >
                                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                    </svg>
                                    <span>Admin</span>
                                </button>
                            )}

                            <button
                                type="button"
                                className={`${styles.navItem} ${isActive('/settings') ? styles.active : ''}`}
                                onClick={() => navigate('/settings')}
                                title="Settings"
                                aria-label="Settings"
                                aria-current={isActive('/settings') ? 'page' : undefined}
                            >
                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                    <circle cx="12" cy="12" r="3" />
                                    <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
                                </svg>
                                <span>Settings</span>
                            </button>
                        </nav>
                    </div>
                </div>

                <div className={styles.bottomSection}>
                    {storage && (
                        <button
                            type="button"
                            className={styles.storageMeter}
                            onClick={() => navigate('/dashboard')}
                            title="View storage breakdown"
                        >
                            <div className={styles.meterHeader}>
                                <span className={styles.meterCaption}>
                                    <strong>{fileService.formatFileSize(storage.total_used)}</strong>
                                    {' / '}
                                    {fileService.formatFileSize(storage.limit || 10 * 1024 * 1024 * 1024)}
                                </span>
                                {backendTag && <span className={styles.meterBackend}>{backendTag}</span>}
                                <span className="srOnly"> — View storage breakdown</span>
                            </div>
                            <div className={styles.meterTrack} aria-hidden="true">
                                <div
                                    className={styles.meterFill}
                                    style={{ width: `${Math.max(2, usagePercent)}%` }}
                                />
                            </div>
                        </button>
                    )}

                    <div className={styles.footerRow}>
                        <button
                            type="button"
                            className={styles.userBadge}
                            onClick={() => navigate('/settings')}
                            title="Account settings"
                        >
                            <span className={styles.avatar} aria-hidden="true">
                                {(user?.username || 'U').slice(0, 1).toUpperCase()}
                            </span>
                            <span className={styles.username}>{user?.username || 'Account'}</span>
                            <span className="srOnly"> — Account settings</span>
                        </button>

                        <div
                            className={styles.themeSwitcher}
                            role="group"
                            aria-label="Theme switcher"
                        >
                            <button
                                type="button"
                                className={`${styles.themeOption} ${theme === 'light' ? styles.themeOptionActive : ''}`}
                                onClick={() => {
                                    if (theme !== 'light') toggleTheme();
                                }}
                                title="Light theme"
                                aria-label="Light theme"
                                aria-pressed={theme === 'light'}
                            >
                                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                    <circle cx="12" cy="12" r="4.5" />
                                    <line x1="12" y1="2" x2="12" y2="4" />
                                    <line x1="12" y1="20" x2="12" y2="22" />
                                    <line x1="4.93" y1="4.93" x2="6.34" y2="6.34" />
                                    <line x1="17.66" y1="17.66" x2="19.07" y2="19.07" />
                                    <line x1="2" y1="12" x2="4" y2="12" />
                                    <line x1="20" y1="12" x2="22" y2="12" />
                                    <line x1="4.93" y1="19.07" x2="6.34" y2="17.66" />
                                    <line x1="17.66" y1="6.34" x2="19.07" y2="4.93" />
                                </svg>
                            </button>
                            <button
                                type="button"
                                className={`${styles.themeOption} ${theme === 'dark' ? styles.themeOptionActive : ''}`}
                                onClick={() => {
                                    if (theme !== 'dark') toggleTheme();
                                }}
                                title="Dark theme"
                                aria-label="Dark theme"
                                aria-pressed={theme === 'dark'}
                            >
                                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                    <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                                </svg>
                            </button>
                        </div>
                    </div>
                </div>
            </aside>
            {children && <div className={styles.childrenContainer}>{children}</div>}
        </>
    )
}