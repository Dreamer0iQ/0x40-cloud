import { Component, type ErrorInfo, type ReactNode } from 'react';
import styles from './errorBoundary.module.scss';

interface ErrorBoundaryProps {
  children: ReactNode;
  /** Resets error state when this key changes (e.g. route pathname). */
  resetKey?: string | number;
  /** Override dev detail display (defaults to import.meta.env.DEV). */
  isDev?: boolean;
  /** Override public route detection (defaults to matching /share/ or /drop/). */
  isPublicRoute?: boolean;
  /** Override reload behavior (for testing). */
  onReload?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  isChunkError: boolean;
  resetAttempted: boolean;
}

function isDynamicImportOrChunkError(error: Error | null | undefined): boolean {
  const msg = error?.message || '';
  return /Loading chunk|ChunkLoadError|Failed to fetch dynamically imported module|Importing a module script failed/i.test(
    msg
  );
}

function detectPublicRoute(): boolean {
  if (typeof window === 'undefined') return false;
  return /^\/(share|drop)(\/|$)/.test(window.location.pathname);
}

export default class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: '',
    isChunkError: false,
    resetAttempted: false,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unexpected rendering error',
      isChunkError: isDynamicImportOrChunkError(error),
    };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && (this.state.hasError || this.state.resetAttempted)) {
      this.setState({
        hasError: false,
        errorMessage: '',
        isChunkError: false,
        resetAttempted: false,
      });
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Unhandled application error:', error, info.componentStack);
  }

  private triggerReload = () => {
    if (this.props.onReload) {
      this.props.onReload();
    } else {
      window.location.reload();
    }
  };

  private handleReset = () => {
    if (this.state.isChunkError || this.state.resetAttempted) {
      this.triggerReload();
      return;
    }
    this.setState({
      hasError: false,
      errorMessage: '',
      isChunkError: false,
      resetAttempted: true,
    });
  };

  private handleGoHome = () => {
    window.location.assign('/dashboard');
  };

  render() {
    const showDevDetails = this.props.isDev ?? import.meta.env.DEV;
    const isPublic = this.props.isPublicRoute ?? detectPublicRoute();

    if (this.state.hasError) {
      return (
        <div className={styles.container} role="alert">
          <div className={styles.card}>
            <span className={styles.eyebrow}>
              <span className={styles.dot} aria-hidden="true" />
              Application Error
            </span>
            <h1 className={styles.title}>Something went wrong</h1>
            <p className={styles.description}>
              An unexpected interface error occurred. Your files and session are safe — retry the view or reload the page.
            </p>
            {showDevDetails && this.state.errorMessage && (
              <pre className={styles.detail}>{this.state.errorMessage}</pre>
            )}
            <div className={styles.actions}>
              <button type="button" className={styles.primaryBtn} onClick={this.handleReset}>
                Try again
              </button>
              <button type="button" className={styles.secondaryBtn} onClick={this.triggerReload}>
                Reload page
              </button>
              {!isPublic && (
                <button type="button" className={styles.secondaryBtn} onClick={this.handleGoHome}>
                  Dashboard
                </button>
              )}
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
