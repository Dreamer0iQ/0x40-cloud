import { Component, type ErrorInfo, type ReactNode } from 'react';
import styles from './errorBoundary.module.scss';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export default class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: '',
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: import.meta.env.DEV
        ? error?.message || 'Unexpected rendering error'
        : '',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Unhandled application error:', error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  private handleReload = () => {
    window.location.reload();
  };

  private handleGoHome = () => {
    window.location.assign('/dashboard');
  };

  render() {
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
            {import.meta.env.DEV && this.state.errorMessage && (
              <pre className={styles.detail}>{this.state.errorMessage}</pre>
            )}
            <div className={styles.actions}>
              <button type="button" className={styles.primaryBtn} onClick={this.handleReset}>
                Try again
              </button>
              <button type="button" className={styles.secondaryBtn} onClick={this.handleReload}>
                Reload page
              </button>
              <button type="button" className={styles.secondaryBtn} onClick={this.handleGoHome}>
                Dashboard
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
