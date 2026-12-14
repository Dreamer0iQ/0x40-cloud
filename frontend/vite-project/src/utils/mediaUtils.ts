import type { FileMetadata } from '../types/file';

const VIDEO_EXTS = new Set(['mp4', 'webm', 'mov', 'm4v', 'mkv', 'ogv']);

export function isVideoMedia(file: FileMetadata): boolean {
    const mime = (file.mime_type || '').toLowerCase();
    if (mime.startsWith('video/')) return true;
    const ext = file.original_name.split('.').pop()?.toLowerCase() || '';
    return VIDEO_EXTS.has(ext);
}
