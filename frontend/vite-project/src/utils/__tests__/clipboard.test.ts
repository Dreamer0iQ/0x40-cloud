import { describe, it, expect, vi, afterEach } from 'vitest';
import { copyTextToClipboard } from '../clipboard';

describe('copyTextToClipboard', () => {
  const originalClipboard = navigator.clipboard;
  const originalExecCommand = document.execCommand;

  afterEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: originalClipboard,
      configurable: true,
      writable: true,
    });
    document.execCommand = originalExecCommand;
    vi.restoreAllMocks();
  });

  it('uses navigator.clipboard.writeText when available', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
      writable: true,
    });

    const ok = await copyTextToClipboard('0x40-secret-link');
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith('0x40-secret-link');
  });

  it('falls back to textarea + execCommand when navigator.clipboard rejects or is unavailable', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockRejectedValue(new Error('Permission denied')) },
      configurable: true,
      writable: true,
    });
    const execSpy = vi.fn().mockReturnValue(true);
    document.execCommand = execSpy;

    const ok = await copyTextToClipboard('fallback-text');
    expect(ok).toBe(true);
    expect(execSpy).toHaveBeenCalledWith('copy');
    // Ensure temporary textarea is cleaned up from DOM
    expect(document.querySelector('textarea')).toBeNull();
  });

  it('returns false when both clipboard API and execCommand fail', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
      writable: true,
    });
    document.execCommand = vi.fn().mockReturnValue(false);

    const ok = await copyTextToClipboard('cannot-copy');
    expect(ok).toBe(false);
    expect(document.querySelector('textarea')).toBeNull();
  });
});
