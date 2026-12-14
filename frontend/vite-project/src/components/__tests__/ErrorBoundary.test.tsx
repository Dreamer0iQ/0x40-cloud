import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ErrorBoundary from '../ErrorBoundary';

function ThrowingChild({ message, shouldThrow = true }: { message: string; shouldThrow?: boolean }) {
  if (shouldThrow) {
    throw new Error(message);
  }
  return <div>Recovered Content</div>;
}

describe('ErrorBoundary component tests', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('catches render errors and hides raw error.message in non-dev mode', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});

    render(
      <ErrorBoundary isDev={false}>
        <ThrowingChild message="SENSITIVE_DB_INTERNAL_DETAIL" />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.getByText('Something went wrong')).toBeInTheDocument();
    expect(screen.queryByText(/SENSITIVE_DB_INTERNAL_DETAIL/)).not.toBeInTheDocument();
  });

  it('displays raw error.message when isDev is true', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});

    render(
      <ErrorBoundary isDev={true}>
        <ThrowingChild message="DEV_DIAGNOSTIC_ERROR" />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.getByText('DEV_DIAGNOSTIC_ERROR')).toBeInTheDocument();
  });

  it('triggers clean page reload on chunk load errors when Try again is clicked', async () => {
    const user = userEvent.setup();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();

    render(
      <ErrorBoundary isDev={false} onReload={onReload}>
        <ThrowingChild message="Failed to fetch dynamically imported module: /assets/chunk.js" />
      </ErrorBoundary>
    );

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it('triggers reload if reset fails a second time on a persistent error', async () => {
    const user = userEvent.setup();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();

    render(
      <ErrorBoundary isDev={false} onReload={onReload}>
        <ThrowingChild message="Persistent render failure" />
      </ErrorBoundary>
    );

    // First Try again attempts in-place reset (child throws again)
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onReload).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toBeInTheDocument();

    // Second Try again falls back to clean reload
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it('resets automatically when resetKey changes (route navigation recovery)', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const { rerender } = render(
      <ErrorBoundary isDev={false} resetKey="/broken">
        <ThrowingChild message="Broken route" shouldThrow={true} />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeInTheDocument();

    rerender(
      <ErrorBoundary isDev={false} resetKey="/dashboard">
        <ThrowingChild message="Healthy route" shouldThrow={false} />
      </ErrorBoundary>
    );

    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByText('Recovered Content')).toBeInTheDocument();
  });

  it('offers Reload page instead of Dashboard navigation on public routes (/share/ and /drop/)', async () => {
    const user = userEvent.setup();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();

    render(
      <ErrorBoundary isDev={false} isPublicRoute={true} onReload={onReload}>
        <ThrowingChild message="Share page crash" />
      </ErrorBoundary>
    );

    expect(screen.queryByRole('button', { name: /Dashboard/i })).not.toBeInTheDocument();
    const reloadBtn = screen.getByRole('button', { name: 'Reload page' });
    await user.click(reloadBtn);
    expect(onReload).toHaveBeenCalledTimes(1);
  });
});
