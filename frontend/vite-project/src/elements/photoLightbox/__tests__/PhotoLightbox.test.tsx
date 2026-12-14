import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import PhotoLightbox from '../PhotoLightbox';
import type { FileMetadata } from '../../../types/file';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getStreamUrl: (id: string) => `/api/files/${id}/stream`,
    downloadFile: vi.fn(),
    formatFileSize: (bytes: number) => `${bytes} B`,
  },
}));

function makePhoto(id: string, name: string, overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id,
    filename: name,
    original_name: name,
    size: 204800,
    mime_type: 'image/jpeg',
    sha256: 'c'.repeat(64),
    virtual_path: '/Photos/',
    folder_name: 'Photos',
    is_starred: false,
    media_width: 1920,
    media_height: 1080,
    camera_make: 'Fujifilm',
    camera_model: 'X-T5',
    created_at: '2026-06-01T12:00:00Z',
    updated_at: '2026-06-01T12:00:00Z',
    ...overrides,
  };
}

describe('PhotoLightbox ARIA pressed/expanded states, Escape/menu isolation & axe', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('exposes aria-pressed on Star, aria-expanded/aria-controls on EXIF drawer toggle, and passes axe', async () => {
    const user = userEvent.setup();
    const photos = [
      makePhoto('p1', 'sunset.jpg', { is_starred: false }),
      makePhoto('p2', 'mountains.jpg', { is_starred: true }),
    ];
    const onToggleStar = vi.fn();

    const { container, rerender } = render(
      <main>
        <PhotoLightbox
          photos={photos}
          currentIndex={0}
          onClose={vi.fn()}
          onNavigate={vi.fn()}
          onToggleStar={onToggleStar}
          onShare={vi.fn()}
        />
      </main>
    );

    const starBtn = screen.getByRole('button', { name: 'Toggle star' });
    const infoBtn = screen.getByRole('button', { name: 'Toggle EXIF and info drawer' });

    expect(starBtn).toHaveAttribute('aria-pressed', 'false');
    expect(infoBtn).toHaveAttribute('aria-expanded', 'false');
    expect(infoBtn).not.toHaveAttribute('aria-controls');

    // Open EXIF drawer -> aria-expanded="true" and linked to drawer via aria-controls
    await user.click(infoBtn);
    expect(infoBtn).toHaveAttribute('aria-expanded', 'true');
    const drawerId = infoBtn.getAttribute('aria-controls');
    expect(drawerId).toBeTruthy();
    const drawer = container.querySelector(`#${CSS.escape(drawerId!)}`);
    expect(drawer).not.toBeNull();
    expect(screen.getByText('Fujifilm X-T5')).toBeInTheDocument();

    await expectNoAxeViolations(container);

    // Rerender on starred second photo -> aria-pressed="true"
    rerender(
      <main>
        <PhotoLightbox
          photos={photos}
          currentIndex={1}
          onClose={vi.fn()}
          onNavigate={vi.fn()}
          onToggleStar={onToggleStar}
          onShare={vi.fn()}
        />
      </main>
    );
    expect(screen.getByRole('button', { name: 'Toggle star' })).toHaveAttribute(
      'aria-pressed',
      'true'
    );
  });

  it('isolates Escape and navigation shortcuts when a newer dialog, open menu, or prevented event sits above PhotoLightbox', () => {
    const photos = [makePhoto('p1', 'one.jpg'), makePhoto('p2', 'two.jpg')];
    const onClose = vi.fn();
    const onNavigate = vi.fn();

    const { rerender } = render(
      <main>
        <PhotoLightbox
          photos={photos}
          currentIndex={0}
          onClose={onClose}
          onNavigate={onNavigate}
          onToggleStar={vi.fn()}
          onShare={vi.fn()}
        />
        <div role="dialog" aria-modal="true" aria-label="Share Overlay">
          <button type="button">Close Share</button>
        </div>
      </main>
    );

    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'ArrowRight' });
    expect(onClose).not.toHaveBeenCalled();
    expect(onNavigate).not.toHaveBeenCalled();

    // Open role="menu" must also prevent Lightbox from capturing Escape
    rerender(
      <main>
        <PhotoLightbox
          photos={photos}
          currentIndex={0}
          onClose={onClose}
          onNavigate={onNavigate}
          onToggleStar={vi.fn()}
          onShare={vi.fn()}
        />
        <div role="menu" aria-label="Account menu">
          <button type="button" role="menuitem">
            Settings
          </button>
        </div>
      </main>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    // Once stacked overlays are gone, defaultPrevented events are still ignored while normal Escape closes
    rerender(
      <main>
        <PhotoLightbox
          photos={photos}
          currentIndex={0}
          onClose={onClose}
          onNavigate={onNavigate}
          onToggleStar={vi.fn()}
          onShare={vi.fn()}
        />
      </main>
    );

    const preventedEsc = new KeyboardEvent('keydown', {
      key: 'Escape',
      bubbles: true,
      cancelable: true,
    });
    preventedEsc.preventDefault();
    window.dispatchEvent(preventedEsc);
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.keyDown(window, { key: 'ArrowRight' });
    expect(onNavigate).toHaveBeenCalledWith(1);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
