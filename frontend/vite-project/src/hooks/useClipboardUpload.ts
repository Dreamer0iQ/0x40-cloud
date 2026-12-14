import { useEffect, useRef } from 'react';
import { fileService } from '../services/fileService';
import { shareService } from '../services/shareService';
import { useToast } from '../contexts/useToast';
import { copyTextToClipboard } from '../utils/clipboard';
import { emitStorageChanged } from '../utils/storageEvents';

interface UseClipboardUploadOptions {
    currentPath?: string;
    onUploaded?: () => void;
    enabled?: boolean;
}

const MIME_TO_EXT: Record<string, string> = {
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/webp': 'webp',
    'image/gif': 'gif',
    'image/bmp': 'bmp',
    'image/svg+xml': 'svg',
    'image/avif': 'avif',
    'image/heic': 'heic',
    'image/heif': 'heif',
};

function isEditableElement(el: EventTarget | Element | null): boolean {
    if (!el || !(el instanceof HTMLElement)) return false;
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
        return true;
    }
    if (el.isContentEditable) {
        return true;
    }
    return !!el.closest('[contenteditable="true"], [contenteditable=""]');
}

function formatTimestamp(date: Date): string {
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

function normalizeClipboardFile(file: File, index: number, total: number): File {
    const rawName = (file.name || '').trim();
    const isGenericImageName =
        !rawName ||
        rawName.toLowerCase() === 'blob' ||
        /^image\.(png|jpe?g|webp|gif|bmp|avif)$/i.test(rawName);

    if (!isGenericImageName) {
        return file;
    }

    const mimeLower = (file.type || '').toLowerCase();
    const extFromMime = MIME_TO_EXT[mimeLower];
    const extFromName = rawName.includes('.') ? rawName.split('.').pop()?.toLowerCase() : undefined;
    const ext = extFromMime || extFromName || 'png';

    const prefix = mimeLower.startsWith('image/') || /^image\./i.test(rawName) ? 'screenshot' : 'clipboard';
    const suffix = total > 1 ? `-${index + 1}` : '';
    const generatedName = `${prefix}-${formatTimestamp(new Date())}${suffix}.${ext}`;

    return new File([file], generatedName, {
        type: file.type || (ext === 'png' ? 'image/png' : 'application/octet-stream'),
        lastModified: file.lastModified || Date.now(),
    });
}

export function useClipboardUpload({
    currentPath = '/',
    onUploaded,
    enabled = true,
}: UseClipboardUploadOptions) {
    const { addToast } = useToast();
    const onUploadedRef = useRef(onUploaded);
    const currentPathRef = useRef(currentPath);
    const uploadingRef = useRef(false);

    useEffect(() => {
        onUploadedRef.current = onUploaded;
    }, [onUploaded]);

    useEffect(() => {
        currentPathRef.current = currentPath;
    }, [currentPath]);

    useEffect(() => {
        if (!enabled) return;

        const handlePaste = async (e: ClipboardEvent) => {
            if (document.querySelector('[role="dialog"], [role="alertdialog"]')) {
                return;
            }
            if (isEditableElement(document.activeElement) || isEditableElement(e.target)) {
                return;
            }

            const clipboardData = e.clipboardData;
            if (!clipboardData) return;

            const extractedFiles: File[] = [];

            if (clipboardData.items && clipboardData.items.length > 0) {
                for (let i = 0; i < clipboardData.items.length; i++) {
                    const item = clipboardData.items[i];
                    if (item.kind === 'file') {
                        const f = item.getAsFile();
                        if (f) {
                            extractedFiles.push(f);
                        }
                    }
                }
            }

            if (extractedFiles.length === 0 && clipboardData.files && clipboardData.files.length > 0) {
                for (let i = 0; i < clipboardData.files.length; i++) {
                    extractedFiles.push(clipboardData.files[i]);
                }
            }

            if (extractedFiles.length === 0) return;

            e.preventDefault();

            if (uploadingRef.current) {
                addToast('Clipboard upload already in progress', 'info', undefined, 2000);
                return;
            }

            uploadingRef.current = true;
            const preparedFiles = extractedFiles.map((f, idx) =>
                normalizeClipboardFile(f, idx, extractedFiles.length)
            );
            const targetPath = currentPathRef.current || '/';

            addToast(
                preparedFiles.length === 1
                    ? `Uploading ${preparedFiles[0].name}...`
                    : `Uploading ${preparedFiles.length} pasted files...`,
                'info',
                undefined,
                2500
            );

            const uploadedResults: { uploaded: Awaited<ReturnType<typeof fileService.uploadFileSmart>>; fileName: string }[] = [];
            try {
                for (const file of preparedFiles) {
                    const uploaded = await fileService.uploadFileSmart(
                        file,
                        undefined,
                        targetPath
                    );
                    uploadedResults.push({ uploaded, fileName: uploaded.original_name || file.name });
                }

                emitStorageChanged();
                onUploadedRef.current?.();

                if (uploadedResults.length === 1) {
                    const { uploaded, fileName } = uploadedResults[0];
                    addToast(`Uploaded ${fileName}`, 'success', {
                        duration: 8000,
                        action: {
                            label: 'Copy Share Link (24h)',
                            onClick: async () => {
                                try {
                                    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
                                    const share = await shareService.createShare(uploaded.id, {
                                        expires_at: expiresAt,
                                    });
                                    const shareUrl = `${window.location.origin}/share/${share.token}`;
                                    const copied = await copyTextToClipboard(shareUrl);
                                    if (copied) {
                                        addToast('24h share link copied to clipboard', 'success');
                                    } else {
                                        addToast('Share link created, but clipboard copy failed', 'warning');
                                    }
                                } catch (err: unknown) {
                                    console.error('Failed to create 24h share link:', err);
                                    const msg =
                                        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                                        'Failed to create share link';
                                    addToast(msg, 'error');
                                }
                            },
                        },
                    });
                } else {
                    addToast(`Uploaded ${uploadedResults.length} files from clipboard`, 'success');
                }
            } catch (err: unknown) {
                if (uploadedResults.length > 0) {
                    emitStorageChanged();
                    onUploadedRef.current?.();
                }
                console.error('Clipboard upload failed:', err);
                const msg =
                    (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                    'Failed to upload pasted file';
                addToast(msg, 'error');
            } finally {
                uploadingRef.current = false;
            }
        };

        window.addEventListener('paste', handlePaste);
        return () => {
            window.removeEventListener('paste', handlePaste);
        };
    }, [enabled, addToast]);
}
