export interface FileMetadata {
  id: string;
  filename: string;
  original_name: string;
  size: number;
  encrypted_size?: number;
  mime_type: string;
  sha256: string;
  virtual_path: string;
  folder_name: string;
  created_at: string;
  updated_at: string;
  is_starred?: boolean;
  has_thumbnail?: boolean;
  storage_backend?: 'local' | 's3' | string;
  is_e2ee?: boolean;
  pq_key_fingerprint?: string;
  object_key?: string;
  taken_at?: string | null;
  camera_make?: string;
  camera_model?: string;
  media_width?: number;
  media_height?: number;
  orientation?: number;
  gps_lat?: number | null;
  gps_lon?: number | null;
  is_compressed?: boolean;
}

export type MediaTimelineFilter = 'all' | 'image' | 'video';

export interface MediaTimelineResponse {
  files: FileMetadata[];
  next_cursor?: string;
  has_more: boolean;
  total?: number;
}

export interface DuplicateGroup {
  sha256: string;
  size: number;
  count: number;
  wasted_bytes: number;
  files: FileMetadata[];
}

export interface DuplicatesResponse {
  groups: DuplicateGroup[];
  total_groups: number;
  total_wasted_bytes: number;
}

export interface FileVersion {
  id: string;
  file_id: string;
  version_number: number;
  storage_backend: string;
  sha256: string;
  mime_type: string;
  size: number;
  encrypted_size: number;
  created_at: string;
}

export interface FileVersionsResponse {
  file_id: string;
  current: {
    original_name: string;
    size: number;
    sha256: string;
    mime_type: string;
    updated_at: string;
  };
  versions: FileVersion[];
}

export interface FileUploadResponse {
  id: string;
  filename: string;
  original_name?: string;
  size: number;
  mime_type: string;
  sha256: string;
  virtual_path: string;
  folder_name: string;
  created_at: string;
  has_thumbnail?: boolean;
  storage_backend?: string;
}

export interface FileListResponse {
  files: FileMetadata[];
}

export interface StorageStats {
  total_used: number;
  image_size: number;
  video_size: number;
  audio_size?: number;
  doc_size: number;
  other_size: number;
  trash_size: number;
  versions_size?: number;
  limit: number;
  physical_total: number;
  physical_free: number;
  storage_backend?: 'local' | 's3' | string;
}

export interface ChunkUploadInitRequest {
  filename: string;
  size: number;
  mime_type?: string;
  virtual_path?: string;
  folder_name?: string;
  chunk_size?: number;
}

export interface ChunkUploadInitResponse {
  upload_id: string;
  chunk_size: number;
  total_chunks: number;
  uploaded_chunks: number[];
}

export interface ChunkUploadProgressResponse {
  chunk_index: number;
  uploaded_count: number;
  total_chunks: number;
}

export interface UploadProgressInfo {
  percent: number;
  loadedBytes: number;
  totalBytes: number;
}

export type BatchActionType = 'delete' | 'restore' | 'permanent_delete' | 'move';

export interface BatchActionRequest {
  action: BatchActionType;
  file_ids: string[];
  target_path?: string;
}

export interface BatchActionResponse {
  affected: number;
}
