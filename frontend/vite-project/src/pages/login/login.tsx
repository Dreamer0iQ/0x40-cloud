import { useEffect, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { authService } from '../../services/authService';
import type { AuthProvidersResponse } from '../../types/auth';
import { formatWebAuthnError, isWebAuthnSupported } from '../../utils/webauthn';
import { resolveOidcErrorMessage } from '../../utils/oidcError';
import { resolveSafePostLoginPath } from '../../utils/pathUtils';
import styles from './login.module.scss';
import DataPulseLoader from '../../elements/Logo/DataPulseLoader';

interface LoginProps {
    onAuthSuccess: (redirectTo?: string) => void;
}

export default function Login({ onAuthSuccess }: LoginProps) {
    const navigate = useNavigate();
    const location = useLocation();
    const [searchParams] = useSearchParams();
    const redirectTarget = resolveSafePostLoginPath(
        (location.state as { from?: unknown } | null)?.from
    );

    const [isRegister, setIsRegister] = useState(false);
    const [registrationDisabled, setRegistrationDisabled] = useState(false);
    const [providers, setProviders] = useState<AuthProvidersResponse | null>(null);
    const [username, setUsername] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [showConfirmPassword, setShowConfirmPassword] = useState(false);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);
    const [altAuthLoading, setAltAuthLoading] = useState<'passkey' | 'forward' | null>(null);

    // 2FA challenge state
    const [challengeToken, setChallengeToken] = useState<string | null>(null);
    const [totpCode, setTotpCode] = useState('');

    const oidcErrorParam = searchParams.get('oidc_error');

    useEffect(() => {
        const mapped = resolveOidcErrorMessage(oidcErrorParam);
        if (mapped) {
            setError(mapped);
        }
    }, [oidcErrorParam]);

    useEffect(() => {
        let active = true;

        authService
            .getSetupStatus()
            .then((status) => {
                if (active && status.needs_setup) {
                    navigate('/setup', { replace: true });
                }
            })
            .catch(() => {
                // Ignore if setup endpoint is unavailable
            });

        authService
            .getAuthProviders()
            .then((data) => {
                if (!active) return;
                setProviders(data);
                if (data.registration_enabled === false || data.registration_disabled) {
                    setRegistrationDisabled(true);
                    setIsRegister(false);
                }
            })
            .catch(() => {
                // Keep default if endpoint unreachable
            });

        authService
            .getRegistrationStatus()
            .then((status) => {
                if (active && status.disabled) {
                    setRegistrationDisabled(true);
                    setIsRegister(false);
                }
            })
            .catch(() => {
                // Keep default if endpoint unreachable
            });

        return () => {
            active = false;
        };
    }, [navigate]);

    const handlePasskeyLogin = async () => {
        setError('');
        setAltAuthLoading('passkey');
        try {
            await authService.loginWithPasskey(email.trim() || undefined);
            onAuthSuccess(redirectTarget);
        } catch (err: unknown) {
            setError(formatWebAuthnError(err, 'Passkey sign-in failed'));
        } finally {
            setAltAuthLoading(null);
        }
    };

    const handleOIDCLogin = () => {
        window.location.href = authService.getOIDCLoginUrl();
    };

    const handleForwardAuthLogin = async () => {
        setError('');
        setAltAuthLoading('forward');
        try {
            await authService.forwardAuthLogin();
            onAuthSuccess(redirectTarget);
        } catch (err: unknown) {
            const e = err as { response?: { data?: { error?: string } }; message?: string };
            setError(e.response?.data?.error || e.message || 'Proxy SSO sign-in failed');
        } finally {
            setAltAuthLoading(null);
        }
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setError('');
        setLoading(true);

        try {
            if (challengeToken) {
                const trimmedCode = totpCode.trim();
                if (!trimmedCode) {
                    setError('Please enter your 6-digit code or backup code');
                    setLoading(false);
                    return;
                }
                await authService.login2FA(challengeToken, trimmedCode);
                onAuthSuccess(redirectTarget);
                return;
            }

            if (isRegister) {
                if (password !== confirmPassword) {
                    setError('Passwords do not match');
                    setLoading(false);
                    return;
                }

                const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                if (!emailRegex.test(email)) {
                    setError('Please enter a valid email address');
                    setLoading(false);
                    return;
                }

                if (username.length < 3) {
                    setError('Username must be at least 3 characters long');
                    setLoading(false);
                    return;
                }

                if (password.length < 8) {
                    setError('Password must be at least 8 characters long');
                    setLoading(false);
                    return;
                }

                await authService.register({
                    username,
                    email,
                    password,
                    confirm_password: confirmPassword,
                });

                onAuthSuccess(redirectTarget);
            } else {
                const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                if (!emailRegex.test(email)) {
                    setError('Please enter a valid email address');
                    setLoading(false);
                    return;
                }

                const result = await authService.login({
                    email,
                    password,
                });

                if (result.requires_2fa && result.challenge_token) {
                    setChallengeToken(result.challenge_token);
                    setTotpCode('');
                    setError('');
                    return;
                }

                if (result.user) {
                    authService.setCachedUser(result.user);
                    onAuthSuccess(redirectTarget);
                }
            }
        } catch (err: unknown) {
            console.error('Auth error:', err);
            const e = err as { response?: { data?: { error?: string } }; message?: string };
            const errorMessage = e.response?.data?.error || e.message || 'An error occurred';
            setError(errorMessage);
        } finally {
            setLoading(false);
        }
    };

    const handleBackToLogin = () => {
        setChallengeToken(null);
        setTotpCode('');
        setError('');
    };

    const showPasskeyBtn = Boolean(providers?.passkeys_enabled && isWebAuthnSupported());
    const showOidcBtn = Boolean(providers?.oidc_enabled);
    const showForwardBtn = Boolean(providers?.forward_auth_enabled);
    const hasAltProviders = !challengeToken && !isRegister && (showPasskeyBtn || showOidcBtn || showForwardBtn);
    const isBusy = loading || altAuthLoading !== null;

    return (
        <main className={styles.container}>
            <div className={styles.leftSide}>
                <div className={styles.leftContent}>
                    <h1 className={styles.logo}>0x40 cloud</h1>
                    <div className={styles.welcomeText}>
                        <h2>Welcome!</h2>
                        <p>
                            <span className={styles.bold}>Build, Create</span>
                            <span className={styles.light}>, and Innovate with cloud</span>
                        </p>
                    </div>
                </div>
            </div>

            <div className={styles.rightSide}>
                <div className={styles.loginForm}>
                    <h2 className={styles.loginTitle}>
                        {challengeToken ? 'Two-Factor Auth' : isRegister ? 'Register' : 'Login'}
                    </h2>

                    {challengeToken && (
                        <p className={styles.twoFaSubtitle}>
                            Enter the 6-digit code from your authenticator app or a one-time backup code.
                        </p>
                    )}

                    {error && (
                        <div className={styles.error} role="alert">
                            {error}
                        </div>
                    )}

                    <form onSubmit={handleSubmit}>
                        {challengeToken ? (
                            <div className={styles.inputGroup}>
                                <label htmlFor="totpCode">Verification Code</label>
                                <input
                                    type="text"
                                    id="totpCode"
                                    className={styles.totpInput}
                                    value={totpCode}
                                    onChange={(e) => setTotpCode(e.target.value)}
                                    placeholder="000000"
                                    autoComplete="one-time-code"
                                    autoFocus
                                    required
                                />
                            </div>
                        ) : (
                            <>
                                {isRegister && (
                                    <div className={styles.inputGroup}>
                                        <label htmlFor="username">Username</label>
                                        <input
                                            type="text"
                                            id="username"
                                            value={username}
                                            onChange={(e) => setUsername(e.target.value)}
                                            placeholder="user01"
                                            autoComplete="username"
                                            required
                                        />
                                    </div>
                                )}

                                <div className={styles.inputGroup}>
                                    <label htmlFor="email">Email</label>
                                    <input
                                        type="email"
                                        id="email"
                                        value={email}
                                        onChange={(e) => setEmail(e.target.value)}
                                        placeholder="email@example.com"
                                        autoComplete={isRegister ? 'email' : 'username webauthn'}
                                        required
                                    />
                                </div>

                                <div className={styles.inputGroup}>
                                    <label htmlFor="password">Password</label>
                                    <div className={styles.passwordWrapper}>
                                        <input
                                            type={showPassword ? 'text' : 'password'}
                                            id="password"
                                            value={password}
                                            onChange={(e) => setPassword(e.target.value)}
                                            placeholder="••••••••"
                                            autoComplete={isRegister ? 'new-password' : 'current-password'}
                                            required
                                        />
                                        <button
                                            type="button"
                                            className={styles.togglePassword}
                                            onClick={() => setShowPassword(!showPassword)}
                                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                                            aria-pressed={showPassword}
                                        >
                                            <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                                                <path d="M10 4C5 4 1.73 7.11 1 10c.73 2.89 4 6 9 6s8.27-3.11 9-6c-.73-2.89-4-6-9-6zm0 10c-2.21 0-4-1.79-4-4s1.79-4 4-4 4 1.79 4 4-1.79 4-4 4zm0-6.5c-1.38 0-2.5 1.12-2.5 2.5s1.12 2.5 2.5 2.5 2.5-1.12 2.5-2.5-1.12-2.5-2.5-2.5z" fill="currentColor" />
                                            </svg>
                                        </button>
                                    </div>
                                </div>

                                {isRegister && (
                                    <div className={styles.inputGroup}>
                                        <label htmlFor="confirmPassword">Confirm Password</label>
                                        <div className={styles.passwordWrapper}>
                                            <input
                                                type={showConfirmPassword ? 'text' : 'password'}
                                                id="confirmPassword"
                                                value={confirmPassword}
                                                onChange={(e) => setConfirmPassword(e.target.value)}
                                                placeholder="••••••••"
                                                autoComplete="new-password"
                                                required
                                            />
                                            <button
                                                type="button"
                                                className={styles.togglePassword}
                                                onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                                aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                                                aria-pressed={showConfirmPassword}
                                            >
                                                <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                                                    <path d="M10 4C5 4 1.73 7.11 1 10c.73 2.89 4 6 9 6s8.27-3.11 9-6c-.73-2.89-4-6-9-6zm0 10c-2.21 0-4-1.79-4-4s1.79-4 4-4 4 1.79 4 4-1.79 4-4 4zm0-6.5c-1.38 0-2.5 1.12-2.5 2.5s1.12 2.5 2.5 2.5 2.5-1.12 2.5-2.5-1.12-2.5-2.5-2.5z" fill="currentColor" />
                                                </svg>
                                            </button>
                                        </div>
                                    </div>
                                )}
                            </>
                        )}

                        <button type="submit" className={styles.loginButton} disabled={isBusy}>
                            {loading ? (
                                <span className={styles.loadingContainer}>
                                    <DataPulseLoader width={24} height={24} />
                                </span>
                            ) : (
                                <>
                                    {challengeToken ? 'Verify & Sign In' : isRegister ? 'Sign up' : 'Login'}
                                    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                                        <path d="M6 3L11 8L6 13" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                                    </svg>
                                </>
                            )}
                        </button>
                    </form>

                    {hasAltProviders && (
                        <>
                            <div className={styles.divider}>
                                <span>Or continue with</span>
                            </div>

                            <div className={styles.altAuthStack}>
                                {showPasskeyBtn && (
                                    <button
                                        type="button"
                                        className={styles.providerButton}
                                        onClick={() => void handlePasskeyLogin()}
                                        disabled={isBusy}
                                    >
                                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <circle cx="8" cy="15" r="4" />
                                            <path d="M10.85 12.15 19 4" />
                                            <path d="m18 5 2 2" />
                                            <path d="m15 8 2 2" />
                                        </svg>
                                        <span>
                                            {altAuthLoading === 'passkey' ? 'Waiting for passkey…' : 'Sign in with Passkey'}
                                        </span>
                                    </button>
                                )}

                                {showOidcBtn && (
                                    <button
                                        type="button"
                                        className={styles.providerButton}
                                        onClick={handleOIDCLogin}
                                        disabled={isBusy}
                                    >
                                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                        </svg>
                                        <span>
                                            Continue with {providers?.oidc_display_name || 'SSO'}
                                        </span>
                                    </button>
                                )}

                                {showForwardBtn && (
                                    <button
                                        type="button"
                                        className={styles.subtleProviderButton}
                                        onClick={() => void handleForwardAuthLogin()}
                                        disabled={isBusy}
                                    >
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                        </svg>
                                        <span>
                                            {altAuthLoading === 'forward'
                                                ? 'Authenticating…'
                                                : `Sign in via ${providers?.forward_auth_display_name || 'Proxy SSO'}`}
                                        </span>
                                    </button>
                                )}
                            </div>
                        </>
                    )}

                    {challengeToken ? (
                        <p className={styles.createAccount}>
                            <button type="button" onClick={handleBackToLogin}>
                                ← Back to Login
                            </button>
                        </p>
                    ) : !registrationDisabled ? (
                        <>
                            {!hasAltProviders && (
                                <div className={styles.divider}>
                                    <span>Or</span>
                                </div>
                            )}

                            <p className={styles.createAccount}>
                                {isRegister ? (
                                    <>
                                        Already have account?{' '}
                                        <button
                                            type="button"
                                            onClick={() => {
                                                setError('');
                                                setIsRegister(false);
                                            }}
                                        >
                                            Login
                                        </button>
                                    </>
                                ) : (
                                    <>
                                        Don&apos;t have account?{' '}
                                        <button
                                            type="button"
                                            onClick={() => {
                                                setError('');
                                                setIsRegister(true);
                                            }}
                                        >
                                            Create Account
                                        </button>
                                    </>
                                )}
                            </p>
                        </>
                    ) : null}
                </div>
            </div>
        </main>
    );
}