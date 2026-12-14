const STORAGE_CHANGED_EVENT = '0x40-storage-changed';

/**
 * Broadcasts that storage usage / files / snapshots have changed so persistent
 * chrome (such as the sidebar quota bar and dashboard storage widget) can refresh.
 */
export function emitStorageChanged(): void {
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
