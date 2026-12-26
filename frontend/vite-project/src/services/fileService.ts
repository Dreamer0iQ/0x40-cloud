import axios from 'axios';
import api from '../api/axios';
import type {
  FileUploadResponse,
  FileListResponse,
  FileMetadata,
  FileVersionsResponse,
  StorageStats,
  ChunkUploadInitResponse,
  ChunkUploadProgressResponse,
  UploadProgressInfo,
  BatchActionType,
  BatchActionResponse,
  DuplicatesResponse,
  MediaTimelineFilter,
  MediaTimelineResponse,
} from '../types/file';

const CHUNK_THRESHOLD_BYTES = 5 * 1024 * 1024; // 5 MB
const DEFAULT_CHUNK_SIZE = 5 * 1024 * 1024; // 5 MB
const MAX_CHUNK_RETRIES = 3;

const getApiBaseUrl = (): string => {
  const base = api.defaults.baseURL || '/api';
  return base.endsWith('/') ? base.slice(0, -1) : base;
};

const isAbortError = (err: unknown): boolean => {
  if (axios.isCancel(err)) return true;
  if (err && typeof err === 'object') {
    const e = err as { name?: string; code?: string };
    if (e.name === 'CanceledError' || e.name === 'AbortError' || e.code === 'ERR_CANCELED') {
      return true;
    }
  }
  return false;
};

const delay = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Upload cancelled', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Upload cancelled', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });

const triggerBrowserDownload = (url: string, filename?: string) => {
  const link = document.createElement('a');
  link.href = url;
  if (filename) {
    link.setAttribute('download', filename);
  }
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
};

export const fileService = {
  getStorageStats: async (): Promise<StorageStats> => {
    const response = await api.get<StorageStats>('/files/storage');
    return response.data;
  },

  getStreamUrl: (fileId: string): string => {
    return `${getApiBaseUrl()}/files/${encodeURIComponent(fileId)}/download?inline=true&preview=true`;
  },

  getThumbnailUrl: (fileId: string): string => {
    return `${getApiBaseUrl()}/files/${encodeURIComponent(fileId)}/thumbnail`;
  },

  getDownloadUrl: (fileId: string): string => {
    return `${getApiBaseUrl()}/files/${encodeURIComponent(fileId)}/download`;
  },

  uploadFile: async (
    file: File,
    onProgress?: (progress: number, info?: UploadProgressInfo) => void,
    virtualPath?: string,
    folderName?: string,
    signal?: AbortSignal
  ): Promise<FileUploadResponse> => {
    const formData = new FormData();
    formData.append('file', file);

    if (virtualPath) {
      formData.append('virtual_path', virtualPath);
    }
    if (folderName) {
      formData.append('folder_name', folderName);
    }

    const response = await api.post<FileUploadResponse>('/files/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      signal,
      onUploadProgress: (progressEvent) => {
        const total = progressEvent.total || file.size || 1;
        const loaded = Math.min(progressEvent.loaded, total);
        const percent = Math.round((loaded * 100) / total);
        onProgress?.(percent, { percent, loadedBytes: loaded, totalBytes: total });
      },
    });

    onProgress?.(100, { percent: 100, loadedBytes: file.size, totalBytes: file.size });
    return response.data;
  },

  uploadFileSmart: async (
    file: File,
    onProgress?: (progress: number, info?: UploadProgressInfo) => void,
    virtualPath?: string,
    folderName?: string,
    signal?: AbortSignal
  ): Promise<FileUploadResponse> => {
    if (file.size <= CHUNK_THRESHOLD_BYTES) {
      return fileService.uploadFile(file, onProgress, virtualPath, folderName, signal);
    }

    // Chunked resumable upload for files > 5MB
    const initResp = await api.post<ChunkUploadInitResponse>(
      '/files/uploads/init',
      {
        filename: file.name,
        size: file.size,
        mime_type: file.type || 'application/octet-stream',
        virtual_path: virtualPath || '/',
        folder_name: folderName || '',
        chunk_size: DEFAULT_CHUNK_SIZE,
      },
      { signal }
    );

    const { upload_id, chunk_size, total_chunks, uploaded_chunks } = initResp.data;
    const uploadedSet = new Set<number>(uploaded_chunks || []);
    const effectiveChunkSize = chunk_size || DEFAULT_CHUNK_SIZE;

    let completedBytes = 0;
    for (const idx of uploadedSet) {
      const start = idx * effectiveChunkSize;
      const end = Math.min(file.size, start + effectiveChunkSize);
      completedBytes += Math.max(0, end - start);
    }

    if (completedBytes > 0) {
      const percent = Math.min(99, Math.round((completedBytes * 100) / file.size));
      onProgress?.(percent, { percent, loadedBytes: completedBytes, totalBytes: file.size });
    }

    try {
      for (let i = 0; i < total_chunks; i++) {
        if (signal?.aborted) {
          throw new DOMException('Upload cancelled', 'AbortError');
        }
        if (uploadedSet.has(i)) {
          continue;
        }

        const start = i * effectiveChunkSize;
        const end = Math.min(file.size, start + effectiveChunkSize);
        const chunkBlob = file.slice(start, end);
        const chunkLen = end - start;

        let attempt = 0;
        while (true) {
          try {
            await api.put<ChunkUploadProgressResponse>(
              `/files/uploads/${encodeURIComponent(upload_id)}/chunks/${i}`,
              chunkBlob,
              {
                headers: {
                  'Content-Type': 'application/octet-stream',
                },
                transformRequest: [(data) => data],
                signal,
                onUploadProgress: (evt) => {
                  const chunkLoaded = Math.min(evt.loaded, chunkLen);
                  const currentLoaded = Math.min(file.size, completedBytes + chunkLoaded);
                  const percent = Math.min(99, Math.round((currentLoaded * 100) / file.size));
                  onProgress?.(percent, {
                    percent,
                    loadedBytes: currentLoaded,
                    totalBytes: file.size,
                  });
                },
              }
            );
            break;
          } catch (err) {
            if (isAbortError(err) || signal?.aborted) {
              throw err;
            }
            const status = axios.isAxiosError(err) ? err.response?.status : undefined;
            const isTransient = !status || status >= 500 || status === 429 || status === 408;
            attempt++;
            if (!isTransient || attempt > MAX_CHUNK_RETRIES) {
              throw err;
            }
            await delay(500 * Math.pow(2, attempt - 1), signal);
          }
        }

        completedBytes += chunkLen;
        const percent = Math.min(99, Math.round((completedBytes * 100) / file.size));
        onProgress?.(percent, { percent, loadedBytes: completedBytes, totalBytes: file.size });
      }

      const completeResp = await api.post<FileUploadResponse>(
        `/files/uploads/${encodeURIComponent(upload_id)}/complete`,
        undefined,
        { signal }
      );
      onProgress?.(100, { percent: 100, loadedBytes: file.size, totalBytes: file.size });
      return completeResp.data;
    } catch (err) {
      if (isAbortError(err) || signal?.aborted) {
        // Best-effort cleanup of cancelled upload session
        api.delete(`/files/uploads/${encodeURIComponent(upload_id)}`).catch(() => {});
      }
      throw err;
    }
  },

  uploadFiles: async (
    files: File[],
    onProgress?: (fileIndex: number, progress: number, info?: UploadProgressInfo) => void,
    virtualPath?: string,
    folderName?: string,
    signal?: AbortSignal
  ): Promise<FileUploadResponse[]> => {
    const results: FileUploadResponse[] = [];
    for (let index = 0; index < files.length; index++) {
      if (signal?.aborted) {
        throw new DOMException('Upload cancelled', 'AbortError');
      }
      const res = await fileService.uploadFileSmart(
        files[index],
        (progress, info) => onProgress?.(index, progress, info),
        virtualPath,
        folderName,
        signal
      );
      results.push(res);
    }
    return results;
  },

  uploadFolder: async (
    files: File[],
    folderName: string,
    onProgress?: (fileIndex: number, progress: number, info?: UploadProgressInfo) => void,
    parentPath?: string,
    signal?: AbortSignal
  ): Promise<FileUploadResponse[]> => {
    const results: FileUploadResponse[] = [];
    for (let index = 0; index < files.length; index++) {
      if (signal?.aborted) {
        throw new DOMException('Upload cancelled', 'AbortError');
      }
      const file = files[index];
      const relativePath = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      const pathParts = relativePath.split('/');
      pathParts.pop(); // remove filename

      // Replace top-level folder segment with custom folderName if present
      if (pathParts.length > 0 && folderName) {
        pathParts[0] = folderName;
      }

      let virtualPath = '/';
      if (parentPath && parentPath !== '/') {
        const prefix = parentPath.endsWith('/') ? parentPath : parentPath + '/';
        virtualPath = prefix + (pathParts.length > 0 ? pathParts.join('/') + '/' : '');
      } else {
        virtualPath = pathParts.length > 0 ? '/' + pathParts.join('/') + '/' : '/';
      }

      const res = await fileService.uploadFileSmart(
        file,
        (progress, info) => onProgress?.(index, progress, info),
        virtualPath,
        folderName,
        signal
      );
      results.push(res);
    }
    return results;
  },

  getUserFiles: async (): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>('/files');
    return response.data.files || [];
  },

  getRecentFiles: async (limit: number = 4, signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>(`/files/recent?limit=${limit}`, { signal });
    return response.data.files || [];
  },

  getSuggestedFiles: async (limit: number = 4, signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>(`/files/suggested?limit=${limit}`, { signal });
    return response.data.files || [];
  },

  getFilesByPath: async (path: string = '/', signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>('/files/by-path', {
      params: { path },
      signal,
    });
    return response.data.files || [];
  },

  searchFiles: async (
    query: string,
    limit: number = 20,
    signal?: AbortSignal
  ): Promise<FileMetadata[]> => {
    if (!query.trim()) return [];
    const response = await api.get<FileListResponse>('/files/search', {
      params: { q: query, limit },
      signal,
    });
    return response.data.files || [];
  },

  // Native streaming browser download (no JS RAM buffering for multi-GB files)
  downloadFile: async (fileId: string, filename: string): Promise<void> => {
    triggerBrowserDownload(fileService.getDownloadUrl(fileId), filename);
  },

  // Native streaming ZIP folder download
  downloadFolder: async (virtualPath: string, folderName: string): Promise<void> => {
    const url = `${getApiBaseUrl()}/files/download-folder?path=${encodeURIComponent(virtualPath)}`;
    triggerBrowserDownload(url, `${folderName}.zip`);
  },

  // Direct preview blob fetch (used only for client-parsed document formats like DOCX/XLSX/HEIC/text)
  previewFile: async (fileId: string): Promise<Blob> => {
    const response = await api.get(`/files/${encodeURIComponent(fileId)}/download?preview=true`, {
      responseType: 'blob',
    });
    return response.data;
  },

  deleteFile: async (fileId: string): Promise<void> => {
    await api.delete(`/files/${encodeURIComponent(fileId)}`);
  },

  deleteFolder: async (path: string): Promise<void> => {
    await api.delete('/files/folder', { params: { path } });
  },

  renameFile: async (fileId: string, newName: string): Promise<void> => {
    await api.patch(`/files/${encodeURIComponent(fileId)}/rename`, { new_name: newName });
  },

  renameFolder: async (path: string, newName: string): Promise<{ message: string; new_path: string }> => {
    const response = await api.patch<{ message: string; new_path: string }>('/files/folder/rename', {
      path,
      new_name: newName,
    });
    return response.data;
  },

  toggleStarred: async (fileId: string): Promise<{ is_starred: boolean }> => {
    const response = await api.post(`/files/${encodeURIComponent(fileId)}/star`);
    return response.data;
  },

  toggleStarredFolder: async (path: string): Promise<{ is_starred: boolean }> => {
    const response = await api.post('/files/folder/star', { path });
    return response.data;
  },

  getStarredFiles: async (signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>('/files/starred', { signal });
    return response.data.files || [];
  },

  calculateSHA256: async (file: File): Promise<string> => {
    const buffer = await file.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  },

  formatFileSize: (bytes: number): string => {
    if (!bytes || bytes <= 0) return '0 Bytes';

    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);

    return Math.round((bytes / Math.pow(k, i)) * 100) / 100 + ' ' + sizes[i];
  },

  getDeletedFiles: async (signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>('/files/trash', { signal });
    return response.data.files || [];
  },

  emptyTrash: async (): Promise<void> => {
    await api.delete('/files/trash');
  },

  restoreFile: async (fileId: string): Promise<void> => {
    await api.post(`/files/${encodeURIComponent(fileId)}/restore`);
  },

  deleteFilePermanently: async (fileId: string): Promise<void> => {
    await api.delete(`/files/${encodeURIComponent(fileId)}/permanent`);
  },

  batchAction: async (
    action: BatchActionType,
    fileIds: string[],
    targetPath?: string
  ): Promise<BatchActionResponse> => {
    const response = await api.post<BatchActionResponse>('/files/batch', {
      action,
      file_ids: fileIds,
      ...(targetPath ? { target_path: targetPath } : {}),
    });
    return response.data;
  },

  batchDownload: async (fileIds: string[]): Promise<void> => {
    const response = await api.post(
      '/files/batch/download',
      { file_ids: fileIds },
      { responseType: 'blob' }
    );
    const url = window.URL.createObjectURL(new Blob([response.data], { type: 'application/zip' }));
    triggerBrowserDownload(url, `0x40-files-${Date.now()}.zip`);
    setTimeout(() => window.URL.revokeObjectURL(url), 5000);
  },

  getImages: async (limit: number = 50, signal?: AbortSignal): Promise<FileMetadata[]> => {
    const response = await api.get<FileListResponse>(`/files/images?limit=${limit}`, { signal });
    return response.data.files || [];
  },

  getMediaTimeline: async (
    type: MediaTimelineFilter = 'all',
    cursor?: string,
    limit: number = 60
  ): Promise<MediaTimelineResponse> => {
    const params: Record<string, string | number> = { type, limit };
    if (cursor) {
      params.cursor = cursor;
    }
    try {
      const response = await api.get<MediaTimelineResponse>('/files/media', { params });
      const data = response.data || { files: [], has_more: false };
      const files = Array.isArray(data.files) ? data.files : [];
      const nextCursor = data.next_cursor || undefined;
      return {
        files,
        next_cursor: nextCursor,
        has_more: typeof data.has_more === 'boolean' ? data.has_more : Boolean(nextCursor),
        total: typeof data.total === 'number' ? data.total : undefined,
      };
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 404 && !cursor) {
        const fallback = await fileService.getImages(limit);
        const filtered =
          type === 'video'
            ? fallback.filter((f) => (f.mime_type || '').toLowerCase().startsWith('video/'))
            : type === 'image'
              ? fallback.filter((f) => (f.mime_type || '').toLowerCase().startsWith('image/'))
              : fallback;
        return { files: filtered, has_more: false, total: filtered.length };
      }
      throw err;
    }
  },

  moveFile: async (fileId: string, newPath: string): Promise<void> => {
    await api.patch(`/files/${encodeURIComponent(fileId)}/move`, { new_path: newPath });
  },

  createFolder: async (path: string, name: string): Promise<FileMetadata> => {
    const response = await api.post('/files/folder', { path, name });
    return response.data.folder;
  },

  listVersions: async (fileId: string): Promise<FileVersionsResponse> => {
    const response = await api.get<FileVersionsResponse>(
      `/files/${encodeURIComponent(fileId)}/versions`
    );
    return response.data;
  },

  restoreVersion: async (fileId: string, versionId: string): Promise<FileMetadata> => {
    const response = await api.post<FileMetadata>(
      `/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}/restore`
    );
    return response.data;
  },

  deleteVersion: async (fileId: string, versionId: string): Promise<void> => {
    await api.delete(
      `/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}`
    );
  },

  getVersionDownloadUrl: (fileId: string, versionId: string): string => {
    return `${getApiBaseUrl()}/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}/download`;
  },

  downloadVersion: (fileId: string, versionId: string, filename: string): void => {
    triggerBrowserDownload(fileService.getVersionDownloadUrl(fileId, versionId), filename);
  },

  getDuplicates: async (): Promise<DuplicatesResponse> => {
    const response = await api.get<DuplicatesResponse>('/files/duplicates');
    const data = response.data;
    const groups = Array.isArray(data?.groups) ? data.groups : [];
    const totalWasted =
      typeof data?.total_wasted_bytes === 'number'
        ? data.total_wasted_bytes
        : groups.reduce(
            (sum, group) =>
              sum +
              (typeof group.wasted_bytes === 'number'
                ? group.wasted_bytes
                : Math.max(0, (group.files?.length || 0) - 1) *
                  (group.size || group.files?.[0]?.size || 0)),
            0
          );

    return {
      groups,
      total_groups: typeof data?.total_groups === 'number' ? data.total_groups : groups.length,
      total_wasted_bytes: totalWasted,
    };
  },

  updateFileContent: async (
    fileId: string,
    content: string,
    expectedSha256?: string
  ): Promise<FileMetadata> => {
    const cleanSha = expectedSha256?.trim();
    const headers: Record<string, string> | undefined = cleanSha
      ? {
          'If-Match': `"${cleanSha}"`,
          'X-Expected-SHA256': cleanSha,
        }
      : undefined;
    const response = await api.put<FileMetadata>(
      `/files/${encodeURIComponent(fileId)}/content`,
      { content },
      headers ? { headers } : undefined
    );
    return response.data;
  },

  copyFiles: async (fileIds: string[], targetPath: string): Promise<void> => {
    await api.post('/files/copy', {
      file_ids: fileIds,
      target_path: targetPath,
    });
  },

  isAbortError,
};
