import { fileService } from '../services/fileService';
import type { StorageStats } from '../types/file';

const STORAGE_CHANGED_EVENT = '0x40-storage-changed';
const USER_UPDATED_EVENT = '0x40-user-updated';
const STORAGE_CACHE_TTL_MS = 30_000;

type StorageStatsListener = (stats: StorageStats) => void;

let cachedStats: StorageStats | null = null;
let cachedAt = 0;
let inFlightPromise: Promise<StorageStats> | null = null;
let dirty = false;
let requestEpoch = 0;
let appliedEpoch = 0;
let lastEmissionAt = 0;
let lastKnownUserId: string | number | null = null;
let authResetBound = false;

const statsListeners = new Set<StorageStatsListener>();

function ensureAuthResetListener(): void {
  if (authResetBound || typeof window === 'undefined') return;
  authResetBound = true;
  window.addEventListener(USER_UPDATED_EVENT, (event: Event) => {
    const detail = (event as CustomEvent<{ id?: string | number } | null>).detail;
    if (!detail) {
      lastKnownUserId = null;
      resetStorageStatsCache();
      return;
    }
    const nextId = detail.id ?? null;
    if (lastKnownUserId !== null && nextId !== null && lastKnownUserId !== nextId) {
      resetStorageStatsCache();
    }
    lastKnownUserId = nextId;
  });
}

function startFetch(restoreDirtyOnError = false): Promise<StorageStats> {
  ensureAuthResetListener();
  const epoch = ++requestEpoch;
  dirty = false;
  let failed = false;

  const promise = fileService
    .getStorageStats()
    .then((data) => {
      if (epoch > appliedEpoch) {
        appliedEpoch = epoch;
        cachedStats = data;
        cachedAt = Date.now();
        for (const listener of statsListeners) {
          listener(data);
        }
      }
      return data;
    })
    .catch((err) => {
      failed = true;
      throw err;
    })
    .finally(() => {
      if (inFlightPromise === promise) {
        inFlightPromise = null;
      }
      // If a storage mutation occurred while this request was in flight,
      // immediately run a trailing refetch so no update is silently dropped.
      if (dirty && epoch === requestEpoch) {
        dirty = false;
        void startFetch(true).catch(() => {});
      } else if (failed && restoreDirtyOnError && epoch === requestEpoch) {
        // Mutation-triggered refetch failed: keep cache dirty so subsequent reads
        // retry instead of serving stale cached stats for the remainder of the 30s TTL.
        dirty = true;
      }
    });

  inFlightPromise = promise;
  return promise;
}

/**
 * Returns the cached storage stats if fresh and clean, otherwise null.
 */
export function getCachedStorageStats(): StorageStats | null {
  if (!cachedStats || dirty) return null;
  if (Date.now() - cachedAt >= STORAGE_CACHE_TTL_MS) return null;
  return cachedStats;
}

/**
 * Shared storage stats loader with in-flight deduplication, monotonic epoch
 * protection against stale out-of-order responses, and trailing dirty refetch.
 */
export function getSharedStorageStats(forceRefresh = false): Promise<StorageStats> {
  if (inFlightPromise) {
    if (forceRefresh) {
      dirty = true;
    }
    return inFlightPromise;
  }

  if (
    !forceRefresh &&
    !dirty &&
    cachedStats !== null &&
    Date.now() - cachedAt < STORAGE_CACHE_TTL_MS
  ) {
    return Promise.resolve(cachedStats);
  }

  return startFetch(forceRefresh || dirty);
}

/**
 * Subscribes to live storage stats updates emitted by the shared store.
 */
export function subscribeStorageStats(listener: StorageStatsListener): () => void {
  ensureAuthResetListener();
  statsListeners.add(listener);
  return () => {
    statsListeners.delete(listener);
  };
}

/**
 * Returns the timestamp (ms) of the most recent emitStorageChanged() call.
 */
export function getLastStorageChangeTimestamp(): number {
  return lastEmissionAt;
}

/**
 * Clears cached storage stats and invalidates any in-flight responses.
 */
export function resetStorageStatsCache(): void {
  requestEpoch += 1;
  appliedEpoch = requestEpoch;
  cachedStats = null;
  cachedAt = 0;
  inFlightPromise = null;
  dirty = false;
  lastEmissionAt = 0;
}

/**
 * Broadcasts that storage usage / files / snapshots have changed so persistent
 * chrome (such as the sidebar quota bar, dashboard storage widget, and file
 * recommendations) can refresh without dropping mutations during in-flight fetches.
 */
export function emitStorageChanged(): void {
  lastEmissionAt = Date.now();
  if (inFlightPromise) {
    dirty = true;
  } else if (statsListeners.size > 0) {
    void startFetch(true).catch(() => {});
  } else {
    dirty = true;
  }

  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent(STORAGE_CHANGED_EVENT));
}

/**
 * Subscribes to storage change notifications and returns an unsubscribe cleanup function.
 */
export function onStorageChanged(handler: () => void): () => void {
  if (typeof window === 'undefined') return () => {};
  const listener = () => {
    handler();
  };
  window.addEventListener(STORAGE_CHANGED_EVENT, listener);
  return () => {
    window.removeEventListener(STORAGE_CHANGED_EVENT, listener);
  };
}
