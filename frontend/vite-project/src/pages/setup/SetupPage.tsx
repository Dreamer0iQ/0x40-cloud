import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { authService } from '../../services/authService';
import type { SetupStatusResponse } from '../../types/auth';
import Logo from '../../elements/Logo/Logo';
import DataPulseLoader from '../../elements/Logo/DataPulseLoader';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useTheme } from '../../contexts/useTheme';
import { useToast } from '../../contexts/useToast';
import styles from './setup.module.scss';

export default function SetupPage() {
    const navigate = useNavigate();
    const { theme, toggleTheme } = useTheme();
    const { addToast } = useToast();

    const [checking, setChecking] = useState(true);
    const [status, setStatus] = useState<SetupStatusResponse | null>(null);
    const [username, setUsername] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [showConfirmPassword, setShowConfirmPassword] = useState(false);
    const [disableRegistration, setDisableRegistration] = useState(true);
    const [error, setError] = useState('');
    const [submitting, setSubmitting] = useState(false);

    useEffect(() => {
        let active = true;
        authService
            .getSetupStatus()
            .then((res) => {
                if (!active) return;
                if (!res.needs_setup) {
                    navigate('/login', { replace: true });
                    return;
                }
                setStatus(res);
                setChecking(false);
            })
            .catch(() => {
                if (!active) return;
                // If setup endpoint is disabled or already completed, return to login.
                navigate('/login', { replace: true });
            });

        return () => {
            active = false;
        };
    }, [navigate]);

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setError('');

        const trimmedUser = username.trim();
        const trimmedEmail = email.trim();

        if (trimmedUser.length < 3) {
            setError('Username must be at least 3 characters long.');
            return;
        }
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(trimmedEmail)) {
            setError('Please enter a valid email address.');
            return;
        }
        if (password.length < 8) {
            setError('Password must be at least 8 characters long.');
            return;
        }
        if (password !== confirmPassword) {
            setError('Passwords do not match.');
            return;
        }

        try {
            setSubmitting(true);
            await authService.initSetup({
                username: trimmedUser,
                email: trimmedEmail,
                password,
                confirm_password: confirmPassword,
                disable_registration: disableRegistration,
            });
            addToast('0x40 Cloud initialized — welcome!', 'success');
            navigate('/dashboard', { replace: true });
        } catch (err: unknown) {
            const eObj = err as {
                response?: { status?: number; data?: { error?: string } };
                message?: string;
            };
            if (eObj.response?.status === 409 || eObj.response?.status === 403) {
                addToast('Instance is already initialized', 'info');
                navigate('/login', { replace: true });
                return;
            }
            setError(eObj.response?.data?.error || eObj.message || 'Failed to initialize instance.');
        } finally {
            setSubmitting(false);
        }
    };

    if (checking) {
        return <FullPageLoader />;
    }

    const dbDriver = status?.db_driver || 'postgres';
    const storageBackend = status?.storage_backend || 'local';

    return (
        <div className={styles.container}>
            <header className={styles.header}>
                <div className={styles.brand}>
                    <Logo width={24} height={24} />
                    <span>0x40 Cloud</span>
                </div>
                <button
                    type="button"
                    className={styles.themeBtn}
                    onClick={toggleTheme}
                    title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                    aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                    aria-pressed={theme === 'dark'}
                >
                    {theme === 'dark' ? (
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                        </svg>
                    ) : (
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <circle cx="12" cy="12" r="5" />
                            <line x1="12" y1="1" x2="12" y2="3" />
                            <line x1="12" y1="21" x2="12" y2="23" />
                            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64" />
                            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78" />
                            <line x1="1" y1="12" x2="3" y2="12" />
                            <line x1="21" y1="12" x2="23" y2="12" />
                            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36" />
                            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22" />
                        </svg>
                    )}
                </button>
            </header>

            <main className={styles.content}>
                <div className={styles.card}>
                    <div className={styles.cardHeader}>
                        <span className={styles.eyebrow}>First-Run Setup</span>
                        <h1>Welcome to 0x40 Cloud</h1>
                        <p>
                            Create your initial administrator account to finish provisioning this instance.
                        </p>

                        <div className={styles.envBadges} aria-label="Detected environment">
                            <span className={styles.envBadge}>
                                <span className={styles.dotSuccess} aria-hidden="true" />
                                <span className={styles.envKey}>db</span>
                                <span className={styles.envVal}>{dbDriver}</span>
                            </span>
                            <span className={styles.envBadge}>
                                <span className={styles.dotSuccess} aria-hidden="true" />
                                <span className={styles.envKey}>storage</span>
                                <span className={styles.envVal}>{storageBackend}</span>
                            </span>
                        </div>
                    </div>

                    {error && (
                        <div className={styles.errorBanner} role="alert">
                            {error}
                        </div>
                    )}

                    <form className={styles.form} onSubmit={handleSubmit}>
                        <div className={styles.field}>
                            <label htmlFor="setup-username">Admin Username</label>
                            <input
                                id="setup-username"
                                type="text"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                placeholder="admin"
                                autoComplete="username"
                                autoFocus
                                required
                            />
                        </div>

                        <div className={styles.field}>
                            <label htmlFor="setup-email">Admin Email</label>
                            <input
                                id="setup-email"
                                type="email"
                                value={email}
                                onChange={(e) => setEmail(e.target.value)}
                                placeholder="admin@example.com"
                                autoComplete="email"
                                required
                            />
                        </div>

                        <div className={styles.field}>
                            <label htmlFor="setup-password">Password</label>
                            <div className={styles.passwordWrap}>
                                <input
                                    id="setup-password"
                                    type={showPassword ? 'text' : 'password'}
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    placeholder="At least 8 characters"
                                    autoComplete="new-password"
                                    required
                                />
                                <button
                                    type="button"
                                    className={styles.eyeBtn}
                                    onClick={() => setShowPassword((prev) => !prev)}
                                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                                    aria-pressed={showPassword}
                                >
                                    {showPassword ? 'Hide' : 'Show'}
                                </button>
                            </div>
                        </div>

                        <div className={styles.field}>
                            <label htmlFor="setup-confirm">Confirm Password</label>
                            <div className={styles.passwordWrap}>
                                <input
                                    id="setup-confirm"
                                    type={showConfirmPassword ? 'text' : 'password'}
                                    value={confirmPassword}
                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                    placeholder="Re-enter password"
                                    autoComplete="new-password"
                                    required
                                />
                                <button
                                    type="button"
                                    className={styles.eyeBtn}
                                    onClick={() => setShowConfirmPassword((prev) => !prev)}
                                    aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                                    aria-pressed={showConfirmPassword}
                                >
                                    {showConfirmPassword ? 'Hide' : 'Show'}
                                </button>
                            </div>
                        </div>

                        <label className={styles.toggleRow}>
                            <div className={styles.toggleInfo}>
                                <span className={styles.toggleTitle}>Disable public registration</span>
                                <span className={styles.toggleDesc}>
                                    Block uninvited sign-ups once setup completes. Can be changed later in Admin.
                                </span>
                            </div>
                            <input
                                type="checkbox"
                                checked={disableRegistration}
                                onChange={(e) => setDisableRegistration(e.target.checked)}
                                className={styles.toggleInput}
                            />
                            <span className={styles.toggleTrack} />
                        </label>

                        <button type="submit" className={styles.submitBtn} disabled={submitting}>
                            {submitting ? (
                                <DataPulseLoader width={22} height={22} />
                            ) : (
                                <>
                                    <span>Initialize Cloud</span>
                                    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                                        <path d="M6 3L11 8L6 13" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                                    </svg>
                                </>
                            )}
                        </button>
                    </form>
                </div>
            </main>
        </div>
    );
}
