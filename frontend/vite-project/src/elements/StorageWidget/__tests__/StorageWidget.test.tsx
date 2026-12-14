import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import StorageWidget from '../StorageWidget';
import ToolBar from '../../toolBar/toolbar';
import { fileService } from '../../../services/fileService';
import { emitStorageChanged, resetStorageStatsCache } from '../../../utils/storageEvents';
import type { StorageStats } from '../../../types/file';

vi.mock('../../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../../contexts/useAuth', () => ({
  useAuth: () => ({
    user: { id: 1, username: 'alice', email: 'alice@example.com', role: 'user' },
  }),
}));

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getStorageStats: vi.fn(),
    formatFileSize: (bytes: number) => `${bytes} B`,
  },
}));

const MOCK_STATS: StorageStats = {
  total_used: 2048,
  limit: 1024 * 1024,
  image_size: 1024,
  video_size: 0,
  audio_size: 0,
  doc_size: 1024,
  other_size: 0,
  trash_size: 0,
  physical_total: 1024 * 1024 * 10,
  physical_free: 1024 * 1024 * 8,
  storage_backend: 'local',
};

describe('StorageWidget & ToolBar shared storage stats cache', () => {
  beforeEach(() => {
    resetStorageStatsCache();
    vi.mocked(fileService.getStorageStats).mockResolvedValue(MOCK_STATS);
  });

  afterEach(() => {
    cleanup();
    resetStorageStatsCache();
    vi.clearAllMocks();
  });

  it('deduplicates simultaneous ToolBar + StorageWidget mounts into a single GET /files/storage call', async () => {
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <ToolBar>
          <StorageWidget refreshTrigger={0} />
        </ToolBar>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByText('2048 B')).toHaveLength(2);
    });
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(1);
  });

  it('deduplicates paired emitStorageChanged() + refreshTrigger increment into a single GET /files/storage call', async () => {
    const { rerender } = render(
      <MemoryRouter>
        <StorageWidget refreshTrigger={0} />
      </MemoryRouter>
    );

    expect(await screen.findByText('2048 B')).toBeInTheDocument();
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(1);

    // Simulate Dashboard upload: emitStorageChanged() fires and parent bumps refreshTrigger together
    await act(async () => {
      emitStorageChanged();
      rerender(
        <MemoryRouter>
          <StorageWidget refreshTrigger={1} />
        </MemoryRouter>
      );
    });

    await waitFor(() => {
      expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
    });

    // Ensure no duplicate third call occurred
    await Promise.resolve();
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
  });

  it('triggers a trailing refetch when emitStorageChanged() fires during an in-flight fetch and displays fresh stats', async () => {
    let resolveFirst!: (stats: StorageStats) => void;
    let resolveSecond!: (stats: StorageStats) => void;

    const freshStats: StorageStats = {
      ...MOCK_STATS,
      total_used: 8192,
      image_size: 4096,
      doc_size: 4096,
    };

    vi.mocked(fileService.getStorageStats)
      .mockImplementationOnce(
        () =>
          new Promise<StorageStats>((resolve) => {
            resolveFirst = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<StorageStats>((resolve) => {
            resolveSecond = resolve;
          })
      );

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <ToolBar>
          <StorageWidget refreshTrigger={0} />
        </ToolBar>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(fileService.getStorageStats).toHaveBeenCalledTimes(1);
    });

    // Mutation fires WHILE the initial request is still in flight — must NOT be dropped
    act(() => {
      emitStorageChanged();
    });
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(1);

    // Completing the stale first fetch must immediately launch the trailing refetch
    await act(async () => {
      resolveFirst(MOCK_STATS);
    });

    await waitFor(() => {
      expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
    });

    // Resolving the trailing refetch updates both ToolBar and StorageWidget with fresh stats
    await act(async () => {
      resolveSecond(freshStats);
    });

    await waitFor(() => {
      expect(screen.getAllByText('8192 B')).toHaveLength(2);
    });
  });

  it('keeps cache dirty after a failed mutation-triggered refetch so subsequent reads retry instead of serving stale cached stats', async () => {
    const { getCachedStorageStats, getSharedStorageStats, subscribeStorageStats } = await import(
      '../../../utils/storageEvents'
    );
    const updatedStats: StorageStats = { ...MOCK_STATS, total_used: 4096 };
    vi.mocked(fileService.getStorageStats)
      .mockResolvedValueOnce(MOCK_STATS)
      .mockRejectedValueOnce(new Error('transient 503'))
      .mockResolvedValueOnce(updatedStats);

    const unsubscribe = subscribeStorageStats(() => {});
    try {
      const initial = await getSharedStorageStats();
      expect(initial.total_used).toBe(2048);
      expect(getCachedStorageStats()?.total_used).toBe(2048);

      // Mutation triggers refetch which fails -> cache MUST become dirty (getCachedStorageStats === null)
      emitStorageChanged();
      await waitFor(() => {
        expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
      });
      await waitFor(() => {
        expect(getCachedStorageStats()).toBeNull();
      });

      // Next read MUST retry instead of returning stale 2048 B cached stats
      const retried = await getSharedStorageStats();
      expect(fileService.getStorageStats).toHaveBeenCalledTimes(3);
      expect(retried.total_used).toBe(4096);
      expect(getCachedStorageStats()?.total_used).toBe(4096);
    } finally {
      unsubscribe();
    }
  });

  it('preserves visible text in ToolBar storage meter and user badge accessible names (WCAG 2.5.3 Label in Name)', async () => {
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <ToolBar>
          <StorageWidget refreshTrigger={0} />
        </ToolBar>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByText('2048 B')).toHaveLength(2);
    });

    const storageBtn = screen.getByRole('button', { name: /2048 B.*View storage breakdown/i });
    expect(storageBtn).toBeInTheDocument();

    const accountBtn = screen.getByRole('button', { name: /alice.*Account settings/i });
    expect(accountBtn).toBeInTheDocument();
  });
});
