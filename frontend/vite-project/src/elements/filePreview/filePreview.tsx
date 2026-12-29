import { lazy, Suspense, useCallback, useEffect, useState, useRef, useMemo } from 'react';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import {
    detectPreviewKind,
    getPreviewFileExt,
    hasPdfMagicBytes,
    inspectZipUncompressedSize,
    MAX_CLIENT_PARSE_BYTES,
    MAX_PDF_PREVIEW_BYTES,
    readResponseBounded,
} from '../../utils/previewSafety';
import { copyTextToClipboard } from '../../utils/clipboard';
import { isTopMostDialog, useDialogA11y } from '../../hooks/useDialogA11y';
import { useToast } from '../../contexts/useToast';
import { useOptionalConfirm } from '../../contexts/confirmContext';
import { emitStorageChanged } from '../../utils/storageEvents';
import styles from './filePreview.module.scss';
import type { Sheet, CellValue } from 'read-excel-file/browser';

const MarkdownViewer = lazy(() => import('./MarkdownViewer'));
const PdfViewer = lazy(() => import('./PdfViewer'));

export type PreviewableFile = Pick<FileMetadata, 'id' | 'original_name' | 'size' | 'mime_type'> &
    Partial<Pick<FileMetadata, 'is_e2ee' | 'sha256'>>;

export interface FilePreviewProps {
    file: PreviewableFile;
    onClose?: () => void;
    customStreamUrl?: string;
    customDownloadUrl?: string;
    inline?: boolean;
    files?: FileMetadata[];
    onNavigate?: (file: FileMetadata) => void;
    onFileUpdated?: () => void;
}

const MARKDOWN_EXTS = new Set(['md', 'markdown', 'mdx']);
const TEXT_CODE_EXTS = new Set([
    'txt', 'json', 'xml', 'yaml', 'yml', 'log', 'toml', 'ini', 'conf', 'cfg', 'env',
    'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'html', 'htm', 'css', 'scss', 'sass', 'less',
    'py', 'go', 'java', 'kt', 'swift', 'c', 'cpp', 'cc', 'h', 'hpp', 'cs', 'rs', 'rb', 'php',
    'sh', 'bash', 'zsh', 'fish', 'ps1', 'sql', 'graphql', 'gql', 'vue', 'svelte',
    'gitignore', 'dockerignore', 'dockerfile', 'makefile', 'editorconfig', 'properties',
]);
const EDITABLE_EXTS = new Set([...MARKDOWN_EXTS, ...TEXT_CODE_EXTS]);

const MAX_UNCOMPRESSED_PARSE_BYTES = 50 * 1024 * 1024; // 50 MiB uncompressed ZIP / rendered DOM safety cap
const MAX_EDIT_BYTES = 5 * 1024 * 1024; // 5 MiB limit for inline text/code editing
const MAX_PREVIEW_ROWS = 1000;
const MAX_TABLE_LINES = 5000;
const MAX_PLAIN_PREVIEW_CHARS = 512 * 1024; // 512 KB cap for plain <pre> fallback

function parseCsv(text: string, delimiter: string = ','): string[][] {
    const rows: string[][] = [];
    let currentRow: string[] = [];
    let currentCell = '';
    let inQuotes = false;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const next = text[i + 1];

        if (inQuotes) {
            if (ch === '"' && next === '"') {
                currentCell += '"';
                i++;
            } else if (ch === '"') {
                inQuotes = false;
            } else {
                currentCell += ch;
            }
        } else {
            if (ch === '"') {
                inQuotes = true;
            } else if (ch === delimiter) {
                currentRow.push(currentCell);
                currentCell = '';
            } else if (ch === '\r' && next === '\n') {
                currentRow.push(currentCell);
                rows.push(currentRow);
                currentRow = [];
                currentCell = '';
                i++;
            } else if (ch === '\n' || ch === '\r') {
                currentRow.push(currentCell);
                rows.push(currentRow);
                currentRow = [];
                currentCell = '';
            } else {
                currentCell += ch;
            }
        }
    }

    if (currentCell.length > 0 || currentRow.length > 0) {
        currentRow.push(currentCell);
        rows.push(currentRow);
    }

    return rows;
}

function formatCellValue(cell: CellValue | null | undefined): string {
    if (cell === null || cell === undefined) return '';
    if (cell instanceof Date) {
        return Number.isNaN(cell.getTime()) ? '' : cell.toLocaleDateString();
    }
    if (typeof cell === 'boolean') return cell ? 'TRUE' : 'FALSE';
    return String(cell);
}

interface SheetTableData {
    name: string;
    rows: string[][];
    truncated: boolean;
    totalRows: number;
}

export default function FilePreview({
    file,
    onClose,
    customStreamUrl,
    customDownloadUrl,
    inline = false,
    files,
    onNavigate,
    onFileUpdated,
}: FilePreviewProps) {
    const kind = useMemo(() => detectPreviewKind(file.original_name, file.mime_type), [file.original_name, file.mime_type]);
    const streamUrl = useMemo(
        () => customStreamUrl || fileService.getStreamUrl(file.id),
        [customStreamUrl, file.id]
    );
    const { addToast } = useToast();
    const optionalConfirm = useOptionalConfirm();

    const [heicUrl, setHeicUrl] = useState<string | null>(null);
    const [pdfBytes, setPdfBytes] = useState<Uint8Array | null>(null);
    const [textContent, setTextContent] = useState<string | null>(null);
    const [blobContent, setBlobContent] = useState<Blob | null>(null);
    const [docxSrcDoc, setDocxSrcDoc] = useState<string | null>(null);
    const [sheets, setSheets] = useState<SheetTableData[]>([]);
    const [activeSheetIdx, setActiveSheetIdx] = useState(0);
    const [mdMode, setMdMode] = useState<'rendered' | 'raw'>('rendered');
    const [copied, setCopied] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [isExiting, setIsExiting] = useState(false);

    // Inline editor state
    const [isEditing, setIsEditing] = useState(false);
    const [draft, setDraft] = useState('');
    const [saving, setSaving] = useState(false);
    const [displaySize, setDisplaySize] = useState<number | null>(null);
    const [currentSha256, setCurrentSha256] = useState<string>(file.sha256 || '');

    const modalRef = useRef<HTMLDivElement>(null);
    const editorRef = useRef<HTMLTextAreaElement>(null);
    const closeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
    const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
    const isExitingRef = useRef(false);
    const fileSizeRef = useRef(file.size);
    fileSizeRef.current = file.size;
    const fileSha256Ref = useRef(file.sha256);
    fileSha256Ref.current = file.sha256;

    const previewableFiles = useMemo(
        () => (files || []).filter((f) => f.mime_type !== 'inode/directory' && !f.is_e2ee),
        [files]
    );
    const currentIndex = useMemo(
        () => previewableFiles.findIndex((f) => f.id === file.id),
        [previewableFiles, file.id]
    );
    const canNavigate = !inline && Boolean(onNavigate) && previewableFiles.length > 1 && currentIndex >= 0;
    const prevFile = canNavigate && currentIndex > 0 ? previewableFiles[currentIndex - 1] : null;
    const nextFile =
        canNavigate && currentIndex < previewableFiles.length - 1
            ? previewableFiles[currentIndex + 1]
            : null;

    const isEditable = useMemo(() => {
        if (inline || customStreamUrl) return false;
        if (file.is_e2ee) return false;
        if ((displaySize ?? file.size) > MAX_EDIT_BYTES) return false;
        if (kind !== 'text' && kind !== 'markdown') return false;
        const mime = (file.mime_type || '').toLowerCase();
        const ext = getPreviewFileExt(file.original_name);
        return mime.startsWith('text/') || EDITABLE_EXTS.has(ext);
    }, [inline, customStreamUrl, file.is_e2ee, file.size, file.mime_type, file.original_name, displaySize, kind]);

    useEffect(() => {
        return () => {
            if (closeTimerRef.current !== null) {
                clearTimeout(closeTimerRef.current);
                closeTimerRef.current = null;
            }
            if (copyTimerRef.current !== null) {
                clearTimeout(copyTimerRef.current);
                copyTimerRef.current = null;
            }
        };
    }, []);

    useEffect(() => {
        let cancelled = false;
        let createdObjectUrl: string | null = null;
        const abortController = new AbortController();

        setHeicUrl(null);
        setPdfBytes(null);
        setTextContent(null);
        setBlobContent(null);
        setDocxSrcDoc(null);
        setSheets([]);
        setActiveSheetIdx(0);
        setError(null);
        setIsEditing(false);
        setDraft('');
        setSaving(false);
        setDisplaySize(null);
        setCurrentSha256(fileSha256Ref.current || '');

        // Streamed media types need zero upfront fetch.
        // PDFs are fetched as raw bytes and rendered safely to <canvas> via PDF.js.
        if (kind === 'image' || kind === 'video' || kind === 'audio' || kind === 'none') {
            setLoading(false);
            return;
        }

        const sizeLimit = kind === 'pdf' ? MAX_PDF_PREVIEW_BYTES : MAX_CLIENT_PARSE_BYTES;
        if (fileSizeRef.current > sizeLimit) {
            setLoading(false);
            setError(
                `File is too large for in-browser preview (${fileService.formatFileSize(fileSizeRef.current)}, max ${fileService.formatFileSize(sizeLimit)}). Please download to view.`
            );
            return;
        }

        const loadClientParsed = async () => {
            setLoading(true);
            try {
                const resp = await fetch(streamUrl, {
                    credentials: 'include',
                    signal: abortController.signal,
                });
                if (!resp.ok) {
                    throw new Error(`HTTP ${resp.status}`);
                }

                const etagRaw = resp.headers?.get?.('ETag') || '';
                const cleanedEtag = etagRaw.replace(/^W\//i, '').replace(/^"+|"+$/g, '').trim();
                if (cleanedEtag && !cancelled) {
                    setCurrentSha256(cleanedEtag);
                }

                const buf = await readResponseBounded(resp, sizeLimit, abortController.signal);
                if (cancelled || abortController.signal.aborted) return;

                if (kind === 'pdf') {
                    const bytes = new Uint8Array(buf);
                    if (!hasPdfMagicBytes(bytes)) {
                        throw new Error('INVALID_PDF_SIGNATURE');
                    }
                    setPdfBytes(bytes);
                } else if (kind === 'heic') {
                    const { default: heic2any } = await import('heic2any');
                    if (cancelled || abortController.signal.aborted) return;
                    const heicBlob = new Blob([buf], { type: 'image/heic' });
                    const converted = await heic2any({
                        blob: heicBlob,
                        toType: 'image/jpeg',
                        quality: 0.85,
                    });
                    if (cancelled) return;
                    const outBlob = Array.isArray(converted) ? converted[0] : converted;
                    createdObjectUrl = URL.createObjectURL(outBlob);
                    setHeicUrl(createdObjectUrl);
                } else if (kind === 'docx') {
                    const zipCheck = inspectZipUncompressedSize(buf, MAX_UNCOMPRESSED_PARSE_BYTES);
                    if (!zipCheck.valid) {
                        throw new Error(`UNSAFE_ARCHIVE:${zipCheck.reason || 'Uncompressed size limit exceeded'}`);
                    }
                    setBlobContent(new Blob([buf]));
                } else if (kind === 'spreadsheet') {
                    const ext = getPreviewFileExt(file.original_name);
                    if (ext === 'csv' || ext === 'tsv') {
                        const text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
                        const allRows = parseCsv(text, ext === 'tsv' ? '\t' : ',');
                        const truncated = allRows.length > MAX_PREVIEW_ROWS;
                        setSheets([
                            {
                                name: file.original_name,
                                rows: truncated ? allRows.slice(0, MAX_PREVIEW_ROWS) : allRows,
                                truncated,
                                totalRows: allRows.length,
                            },
                        ]);
                    } else {
                        const zipCheck = inspectZipUncompressedSize(buf, MAX_UNCOMPRESSED_PARSE_BYTES);
                        if (!zipCheck.valid) {
                            throw new Error(`UNSAFE_ARCHIVE:${zipCheck.reason || 'Uncompressed size limit exceeded'}`);
                        }
                        const { default: readXlsxFile } = await import('read-excel-file/browser');
                        if (cancelled || abortController.signal.aborted) return;
                        const parsedSheets: Sheet[] = await readXlsxFile(new Blob([buf]));
                        if (cancelled) return;
                        const mapped: SheetTableData[] = parsedSheets.map((s) => {
                            const totalRows = s.data.length;
                            const truncated = totalRows > MAX_PREVIEW_ROWS;
                            const sliced = truncated ? s.data.slice(0, MAX_PREVIEW_ROWS) : s.data;
                            return {
                                name: s.sheet || 'Sheet',
                                rows: sliced.map((row) => row.map((cell) => formatCellValue(cell))),
                                truncated,
                                totalRows,
                            };
                        });
                        setSheets(mapped);
                    }
                } else if (kind === 'markdown' || kind === 'text') {
                    const text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
                    setTextContent(text);
                }
            } catch (err: unknown) {
                if (
                    cancelled ||
                    abortController.signal.aborted ||
                    (err instanceof DOMException && err.name === 'AbortError')
                ) {
                    return;
                }
                console.error('Failed to load preview:', err);
                const message = err instanceof Error ? err.message : '';
                if (message === 'PREVIEW_TOO_LARGE') {
                    setError(
                        `File exceeds the in-browser preview limit (${fileService.formatFileSize(sizeLimit)}). Please download to view.`
                    );
                } else if (message === 'INVALID_PDF_SIGNATURE') {
                    setError('File does not have a valid PDF signature (%PDF-). Please download to inspect safely.');
                } else if (message.startsWith('UNSAFE_ARCHIVE:')) {
                    setError(
                        `${message.slice('UNSAFE_ARCHIVE:'.length)}. Please download to view.`
                    );
                } else if (kind === 'heic' && message.includes('ERR_LIBHEIF')) {
                    setError('HEIC preview is not supported for this encoding. Please download to view.');
                } else {
                    setError('Failed to load preview. Try downloading the file instead.');
                }
            } finally {
                if (!cancelled) {
                    setLoading(false);
                }
            }
        };

        void loadClientParsed();

        return () => {
            cancelled = true;
            abortController.abort();
            if (createdObjectUrl) {
                URL.revokeObjectURL(createdObjectUrl);
            }
        };
    }, [file.id, file.original_name, kind, streamUrl]);

    useEffect(() => {
        if (kind !== 'docx' || !blobContent) {
            setDocxSrcDoc(null);
            return;
        }
        let cancelled = false;
        const renderDocx = async () => {
            try {
                const [{ renderAsync }, { sanitizeDocxHtml, sanitizeDocxStyleContainer }] = await Promise.all([
                    import('docx-preview'),
                    import('../../utils/documentSanitizer'),
                ]);
                if (cancelled) return;
                const inertDoc = document.implementation.createHTMLDocument('');
                const bodyContainer = inertDoc.createElement('div');
                const styleContainer = inertDoc.createElement('div');
                await renderAsync(blobContent, bodyContainer, styleContainer, {
                    className: 'docx-wrapper',
                    inWrapper: false,
                    useBase64URL: true,
                    renderAltChunks: false,
                });
                if (cancelled) return;

                if (
                    bodyContainer.innerHTML.length + styleContainer.innerHTML.length >
                    MAX_UNCOMPRESSED_PARSE_BYTES
                ) {
                    setError('Rendered document exceeds the 50 MiB browser safety cap. Please download to view.');
                    return;
                }

                const safeBodyHtml = sanitizeDocxHtml(bodyContainer.innerHTML);
                const safeStyleBlock = sanitizeDocxStyleContainer(styleContainer);
                const srcDoc = [
                    '<!doctype html>',
                    '<html>',
                    '<head>',
                    '<meta charset="utf-8" />',
                    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src data:; style-src \'unsafe-inline\'; font-src data:;" />',
                    '<style>html,body{margin:0;padding:24px;background:#ffffff;color:#111111;font-family:system-ui,-apple-system,sans-serif;}.docx-wrapper{margin:0 auto;}</style>',
                    safeStyleBlock,
                    '</head>',
                    '<body>',
                    safeBodyHtml,
                    '</body>',
                    '</html>',
                ].join('');
                setDocxSrcDoc(srcDoc);
            } catch (err) {
                if (cancelled) return;
                console.error('Failed to render DOCX:', err);
                setError('Failed to render document');
            }
        };

        void renderDocx();

        return () => {
            cancelled = true;
        };
    }, [kind, blobContent]);

    const hasUnsavedChanges = isEditing && draft !== (textContent ?? '');

    const confirmDiscardIfDirty = useCallback(async (): Promise<boolean> => {
        if (!hasUnsavedChanges) return true;
        if (optionalConfirm) {
            return optionalConfirm({
                title: 'Discard unsaved changes?',
                message: `Your changes to "${file.original_name}" have not been saved and will be lost.`,
                confirmLabel: 'Discard',
                cancelLabel: 'Keep editing',
                danger: true,
            });
        }
        return typeof window !== 'undefined'
            ? window.confirm(`Discard unsaved changes to "${file.original_name}"?`)
            : true;
    }, [hasUnsavedChanges, optionalConfirm, file.original_name]);

    const handleClose = useCallback(async () => {
        if (!onClose || isExitingRef.current || saving) return;
        if (!(await confirmDiscardIfDirty())) return;
        isExitingRef.current = true;
        setIsExiting(true);
        if (closeTimerRef.current !== null) {
            clearTimeout(closeTimerRef.current);
        }
        closeTimerRef.current = setTimeout(() => {
            closeTimerRef.current = null;
            onClose();
        }, 180);
    }, [onClose, saving, confirmDiscardIfDirty]);

    const handleStartEdit = useCallback(() => {
        if (textContent === null) return;
        setDraft(textContent);
        setIsEditing(true);
        requestAnimationFrame(() => {
            editorRef.current?.focus();
        });
    }, [textContent]);

    const handleCancelEdit = useCallback(async () => {
        if (saving) return;
        if (!(await confirmDiscardIfDirty())) return;
        setIsEditing(false);
        setDraft('');
    }, [saving, confirmDiscardIfDirty]);

    const handleNavigateSafe = useCallback(
        async (targetFile: FileMetadata) => {
            if (!onNavigate || saving) return;
            if (!(await confirmDiscardIfDirty())) return;
            onNavigate(targetFile);
        },
        [onNavigate, saving, confirmDiscardIfDirty]
    );

    const handleSaveEdit = useCallback(async () => {
        if (saving) return;
        try {
            setSaving(true);
            const expectedSha = currentSha256.trim() || undefined;
            const updated = await fileService.updateFileContent(file.id, draft, expectedSha);
            setTextContent(draft);
            if (typeof updated?.sha256 === 'string' && updated.sha256.trim()) {
                setCurrentSha256(updated.sha256.trim());
            }
            const nextSize =
                typeof updated?.size === 'number' ? updated.size : new Blob([draft]).size;
            setDisplaySize(nextSize);
            setIsEditing(false);
            emitStorageChanged();
            addToast(`Saved "${file.original_name}" (new snapshot created)`, 'success');
            onFileUpdated?.();
        } catch (err: unknown) {
            console.error('Failed to save file content:', err);
            const errObj = err as { response?: { status?: number; data?: { error?: string } } };
            const msg =
                errObj?.response?.status === 412
                    ? 'File was modified elsewhere since you opened it. Copy your edits or reload before saving again.'
                    : errObj?.response?.data?.error || 'Failed to save changes';
            addToast(msg, 'error');
        } finally {
            setSaving(false);
        }
    }, [saving, currentSha256, file.id, file.original_name, draft, addToast, onFileUpdated]);

    useEffect(() => {
        if (!hasUnsavedChanges) return;
        const onBeforeUnload = (e: BeforeUnloadEvent) => {
            e.preventDefault();
            e.returnValue = '';
        };
        window.addEventListener('beforeunload', onBeforeUnload);
        return () => window.removeEventListener('beforeunload', onBeforeUnload);
    }, [hasUnsavedChanges]);

    useEffect(() => {
        if (inline || !onClose) return;

        const handleKeyDown = (e: KeyboardEvent) => {
            if (e.defaultPrevented) return;
            if (document.querySelector('[role="menu"], [role="alertdialog"]')) return;
            if (modalRef.current && !isTopMostDialog(modalRef.current)) return;

            if (isEditing && (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
                e.preventDefault();
                void handleSaveEdit();
                return;
            }

            if (e.key === 'Escape') {
                e.preventDefault();
                if (isEditing) {
                    void handleCancelEdit();
                } else {
                    void handleClose();
                }
                return;
            }

            if (isEditing || saving || !canNavigate || !onNavigate) return;
            if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;

            const target = e.target as HTMLElement | null;
            if (
                target &&
                (target.tagName === 'INPUT' ||
                    target.tagName === 'TEXTAREA' ||
                    target.tagName === 'SELECT' ||
                    target.tagName === 'AUDIO' ||
                    target.tagName === 'VIDEO' ||
                    target.isContentEditable)
            ) {
                return;
            }

            if (e.key === 'ArrowLeft' && prevFile) {
                e.preventDefault();
                void handleNavigateSafe(prevFile);
            } else if (e.key === 'ArrowRight' && nextFile) {
                e.preventDefault();
                void handleNavigateSafe(nextFile);
            }
        };

        window.addEventListener('keydown', handleKeyDown);

        return () => {
            window.removeEventListener('keydown', handleKeyDown);
        };
    }, [
        inline,
        onClose,
        isEditing,
        saving,
        canNavigate,
        onNavigate,
        prevFile,
        nextFile,
        handleClose,
        handleCancelEdit,
        handleSaveEdit,
        handleNavigateSafe,
    ]);

    useDialogA11y({
        isOpen: !inline,
        containerRef: modalRef,
        closeOnEscape: false,
        autoFocus: !isEditing,
    });

    const handleDownload = () => {
        if (customDownloadUrl) {
            const link = document.createElement('a');
            link.href = customDownloadUrl;
            link.setAttribute('download', file.original_name);
            link.style.display = 'none';
            document.body.appendChild(link);
            link.click();
            link.remove();
        } else {
            fileService.downloadFile(file.id, file.original_name);
        }
    };

    const handleCopyText = async () => {
        const valueToCopy = isEditing ? draft : textContent;
        if (valueToCopy === null) return;
        const ok = await copyTextToClipboard(valueToCopy);
        if (ok) {
            setCopied(true);
            if (copyTimerRef.current !== null) {
                clearTimeout(copyTimerRef.current);
            }
            copyTimerRef.current = setTimeout(() => {
                copyTimerRef.current = null;
                setCopied(false);
            }, 1800);
        }
    };

    const extLabel = (getPreviewFileExt(file.original_name) || 'FILE').toUpperCase();
    const textPreviewInfo = useMemo(() => {
        if (textContent === null) {
            return { lines: [] as string[], isLarge: false, plainText: '', totalLines: 0, truncated: false };
        }
        const splitLines = textContent.split('\n');
        const totalLines = splitLines.length;
        const exceedsLines = totalLines > MAX_TABLE_LINES;
        const exceedsChars = textContent.length > MAX_PLAIN_PREVIEW_CHARS;
        if (!exceedsLines && !exceedsChars) {
            return { lines: splitLines, isLarge: false, plainText: '', totalLines, truncated: false };
        }
        let plainText = exceedsLines ? splitLines.slice(0, MAX_TABLE_LINES).join('\n') : textContent;
        let truncated = exceedsLines;
        if (plainText.length > MAX_PLAIN_PREVIEW_CHARS) {
            plainText = plainText.slice(0, MAX_PLAIN_PREVIEW_CHARS);
            truncated = true;
        }
        return { lines: [] as string[], isLarge: true, plainText, totalLines, truncated };
    }, [textContent]);
    const draftLineCount = useMemo(() => (isEditing ? draft.split('\n').length : 0), [isEditing, draft]);
    const currentSheet = sheets[activeSheetIdx] || null;
    const effectiveSize = displaySize ?? file.size;

    const renderTextPreview = () => {
        if (textPreviewInfo.isLarge) {
            return (
                <div className={`${styles.codePreview} ${inline ? styles.inlineDoc : ''}`}>
                    <pre className={styles.plainCodePre}>{textPreviewInfo.plainText}</pre>
                    {textPreviewInfo.truncated && (
                        <div className={styles.truncatedNote}>
                            Showing plain text preview (first {Math.min(MAX_TABLE_LINES, textPreviewInfo.totalLines).toLocaleString()} of {textPreviewInfo.totalLines.toLocaleString()} lines). Download file for full content.
                        </div>
                    )}
                </div>
            );
        }

        return (
            <div className={`${styles.codePreview} ${inline ? styles.inlineDoc : ''}`}>
                <table className={styles.codeTable}>
                    <tbody>
                        {textPreviewInfo.lines.map((line, i) => (
                            <tr key={i}>
                                <td className={styles.lineNum}>{i + 1}</td>
                                <td className={styles.lineCode}>{line || '\u00A0'}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        );
    };

    const renderBody = () => {
        if (loading) {
            return (
                <div className={styles.genericPreview} role="status" aria-live="polite">
                    <div className={styles.spinner} aria-hidden="true" />
                    <div className={styles.loading}>Loading preview...</div>
                </div>
            );
        }

        if (error) {
            return (
                <div className={styles.genericPreview} role="alert">
                    <p className={styles.errorText}>{error}</p>
                    <button type="button" className={styles.fallbackDownloadBtn} onClick={handleDownload}>
                        Download file
                    </button>
                </div>
            );
        }

        if (kind === 'image') {
            return (
                <img
                    src={streamUrl}
                    alt={file.original_name}
                    className={`${styles.imagePreview} ${inline ? styles.inlineMedia : ''}`}
                    onError={() => setError('Failed to load image')}
                />
            );
        }

        if (kind === 'heic' && heicUrl) {
            return (
                <img
                    src={heicUrl}
                    alt={file.original_name}
                    className={`${styles.imagePreview} ${inline ? styles.inlineMedia : ''}`}
                />
            );
        }

        if (kind === 'video') {
            return (
                <video
                    src={streamUrl}
                    controls
                    autoPlay={!inline}
                    playsInline
                    className={`${styles.videoPreview} ${inline ? styles.inlineMedia : ''}`}
                />
            );
        }

        if (kind === 'audio') {
            return (
                <div className={styles.audioPlayerCard}>
                    <div className={styles.audioArt}>
                        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M9 18V5l12-2v13" />
                            <circle cx="6" cy="18" r="3" />
                            <circle cx="18" cy="16" r="3" />
                        </svg>
                    </div>
                    <div className={styles.audioMeta}>
                        <div className={styles.audioTitle} title={file.original_name}>
                            {file.original_name}
                        </div>
                        <div className={styles.audioSub}>
                            <span className={styles.extPill}>{extLabel}</span>
                            <span>{fileService.formatFileSize(file.size)}</span>
                        </div>
                    </div>
                    <audio
                        src={streamUrl}
                        controls
                        autoPlay={!inline}
                        className={styles.audioControl}
                    />
                </div>
            );
        }

        if (kind === 'pdf') {
            if (!pdfBytes) {
                return (
                    <div className={styles.genericPreview} role="status" aria-live="polite">
                        <div className={styles.spinner} aria-hidden="true" />
                        <div className={styles.loading}>Loading PDF preview...</div>
                    </div>
                );
            }
            return (
                <Suspense
                    fallback={
                        <div className={styles.genericPreview} role="status" aria-live="polite">
                            <div className={styles.spinner} aria-hidden="true" />
                            <div className={styles.loading}>Loading PDF renderer...</div>
                        </div>
                    }
                >
                    <PdfViewer
                        data={pdfBytes}
                        title={file.original_name}
                        onDownload={handleDownload}
                        compact={inline}
                    />
                </Suspense>
            );
        }

        if (isEditing) {
            return (
                <div className={styles.editorWrapper}>
                    <textarea
                        ref={editorRef}
                        className={styles.codeEditor}
                        value={draft}
                        onChange={(e) => setDraft(e.target.value)}
                        spellCheck={false}
                        disabled={saving}
                        aria-label={`Edit ${file.original_name}`}
                    />
                    <div className={styles.editorStatusBar}>
                        <span>
                            {draftLineCount} {draftLineCount === 1 ? 'line' : 'lines'} · {draft.length} chars
                            {hasUnsavedChanges ? ' · Unsaved' : ''}
                        </span>
                        <span className={styles.editorHint}>⌘S / Ctrl+S to save · Esc to cancel</span>
                    </div>
                </div>
            );
        }

        if (kind === 'markdown' && textContent !== null) {
            if (mdMode === 'raw') {
                return renderTextPreview();
            }

            return (
                <div className={`${styles.markdownPreview} ${inline ? styles.inlineDoc : ''}`}>
                    <Suspense
                        fallback={
                            <div className={styles.genericPreview} role="status" aria-live="polite">
                                <div className={styles.spinner} aria-hidden="true" />
                                <div className={styles.loading}>Loading Markdown renderer...</div>
                            </div>
                        }
                    >
                        <MarkdownViewer content={textContent} />
                    </Suspense>
                </div>
            );
        }

        if (kind === 'text' && textContent !== null) {
            return renderTextPreview();
        }

        if (kind === 'spreadsheet' && currentSheet) {
            const headerRow = currentSheet.rows[0] || [];
            const bodyRows = currentSheet.rows.slice(1);
            const colCount = Math.max(
                headerRow.length,
                ...bodyRows.slice(0, 50).map((r) => r.length),
                1
            );

            return (
                <div className={`${styles.spreadsheetWrapper} ${inline ? styles.inlineDoc : ''}`}>
                    {sheets.length > 1 && (
                        <div className={styles.sheetTabs} role="group" aria-label="Spreadsheet sheets">
                            {sheets.map((s, idx) => (
                                <button
                                    key={`${s.name}-${idx}`}
                                    type="button"
                                    aria-pressed={idx === activeSheetIdx}
                                    className={`${styles.sheetTab} ${idx === activeSheetIdx ? styles.sheetTabActive : ''}`}
                                    onClick={() => setActiveSheetIdx(idx)}
                                >
                                    {s.name}
                                </button>
                            ))}
                        </div>
                    )}
                    <div className={styles.spreadsheetScroll}>
                        {currentSheet.rows.length === 0 ? (
                            <div className={styles.emptySheet}>This sheet is empty</div>
                        ) : (
                            <table className={styles.sheetTable}>
                                <thead>
                                    <tr>
                                        <th className={styles.rowIdxCol}>#</th>
                                        {Array.from({ length: colCount }).map((_, cIdx) => (
                                            <th key={cIdx}>{headerRow[cIdx] ?? ''}</th>
                                        ))}
                                    </tr>
                                </thead>
                                <tbody>
                                    {bodyRows.map((row, rIdx) => (
                                        <tr key={rIdx}>
                                            <td className={styles.rowIdxCol}>{rIdx + 2}</td>
                                            {Array.from({ length: colCount }).map((_, cIdx) => (
                                                <td key={cIdx}>{row[cIdx] ?? ''}</td>
                                            ))}
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        )}
                    </div>
                    {currentSheet.truncated && (
                        <div className={styles.truncatedNote}>
                            Showing first {MAX_PREVIEW_ROWS} of {currentSheet.totalRows} rows. Download for full spreadsheet.
                        </div>
                    )}
                </div>
            );
        }

        if (kind === 'docx') {
            if (!docxSrcDoc) {
                return (
                    <div className={styles.genericPreview} role="status" aria-live="polite">
                        <div className={styles.spinner} aria-hidden="true" />
                        <div className={styles.loading}>Rendering document...</div>
                    </div>
                );
            }
            return (
                <iframe
                    sandbox="allow-popups allow-popups-to-escape-sandbox"
                    srcDoc={docxSrcDoc}
                    title={file.original_name}
                    className={`${styles.documentPreviewFrame} ${inline ? styles.inlineDoc : ''}`}
                />
            );
        }

        return (
            <div className={styles.genericPreview}>
                <svg viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                    <path d="M47.5 22.5V44.5C47.5 47.3002 47.5 48.7005 46.955 49.77C46.4757 50.7108 45.7108 51.4757 44.77 51.955C43.7005 52.5 42.3003 52.5 39.5 52.5H20.5C17.6997 52.5 16.2996 52.5 15.2301 51.955C14.2892 51.4757 13.5243 50.7108 13.045 49.77C12.5 48.7005 12.5 47.3002 12.5 44.5V15.5C12.5 12.6997 12.5 11.2996 13.045 10.2301C13.5243 9.28923 14.2892 8.52432 15.2301 8.04497C16.2996 7.5 17.6997 7.5 20.5 7.5H32.5M47.5 22.5L32.5 7.5M47.5 22.5H35C33.6193 22.5 32.5 21.3807 32.5 20V7.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span className={styles.fileType}>{extLabel}</span>
                <p>Preview not available for this file format</p>
            </div>
        );
    };

    const headerControls = (
        <div className={styles.actions}>
            {canNavigate && onNavigate && !isEditing && (
                <div className={styles.navGroup} aria-label="Navigate files">
                    <button
                        type="button"
                        className={styles.navBtn}
                        onClick={() => prevFile && onNavigate(prevFile)}
                        disabled={!prevFile}
                        title="Previous file (←)"
                        aria-label="Previous file"
                    >
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polyline points="15 18 9 12 15 6" />
                        </svg>
                    </button>
                    <span className={styles.navCounter}>
                        {currentIndex + 1} / {previewableFiles.length}
                    </span>
                    <button
                        type="button"
                        className={styles.navBtn}
                        onClick={() => nextFile && onNavigate(nextFile)}
                        disabled={!nextFile}
                        title="Next file (→)"
                        aria-label="Next file"
                    >
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polyline points="9 18 15 12 9 6" />
                        </svg>
                    </button>
                </div>
            )}

            {isEditing ? (
                <>
                    <button
                        type="button"
                        className={styles.textActionBtn}
                        onClick={() => void handleCancelEdit()}
                        disabled={saving}
                    >
                        Cancel
                    </button>
                    <button
                        type="button"
                        className={styles.primaryActionBtn}
                        onClick={() => void handleSaveEdit()}
                        disabled={saving}
                        title="Save changes (⌘S / Ctrl+S)"
                    >
                        {saving ? 'Saving…' : 'Save'}
                    </button>
                </>
            ) : (
                <>
                    {kind === 'markdown' && textContent !== null && (
                        <div className={styles.segmentedToggle} role="group" aria-label="Markdown view mode">
                            <button
                                type="button"
                                aria-pressed={mdMode === 'rendered'}
                                className={mdMode === 'rendered' ? styles.segActive : ''}
                                onClick={() => setMdMode('rendered')}
                            >
                                Rendered
                            </button>
                            <button
                                type="button"
                                aria-pressed={mdMode === 'raw'}
                                className={mdMode === 'raw' ? styles.segActive : ''}
                                onClick={() => setMdMode('raw')}
                            >
                                Raw
                            </button>
                        </div>
                    )}

                    {isEditable && textContent !== null && (
                        <button
                            type="button"
                            className={styles.textActionBtn}
                            onClick={handleStartEdit}
                            title="Edit file"
                        >
                            Edit
                        </button>
                    )}

                    {(kind === 'text' || kind === 'markdown') && textContent !== null && (
                        <button
                            type="button"
                            className={styles.textActionBtn}
                            onClick={handleCopyText}
                            title="Copy content"
                        >
                            {copied ? 'Copied' : 'Copy'}
                        </button>
                    )}
                </>
            )}

            {!inline && !isEditing && (
                <button type="button" onClick={handleDownload} title="Download" aria-label="Download file">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                        <path d="M21 15V19C21 19.5304 20.7893 20.0391 20.4142 20.4142C20.0391 20.7893 19.5304 21 19 21H5C4.46957 21 3.96086 20.7893 3.58579 20.4142C3.21071 20.0391 3 19.5304 3 19V15M7 10L12 15M12 15L17 10M12 15V3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                </button>
            )}

            {!inline && onClose && (
                <button
                    type="button"
                    onClick={isEditing ? () => void handleCancelEdit() : () => void handleClose()}
                    title={isEditing ? 'Cancel editing' : 'Close'}
                    aria-label={isEditing ? 'Cancel editing' : 'Close preview'}
                    disabled={saving}
                >
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                        <path d="M18 6L6 18M6 6L18 18" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                </button>
            )}
        </div>
    );

    if (inline) {
        const hasInlineToolbar = (kind === 'markdown' || kind === 'text') && textContent !== null;
        return (
            <div className={styles.inlineContainer}>
                {hasInlineToolbar && (
                    <div className={styles.inlineToolbar}>
                        <span className={styles.inlineLabel}>{extLabel} Preview</span>
                        {headerControls}
                    </div>
                )}
                <div className={styles.inlineContent}>{renderBody()}</div>
            </div>
        );
    }

    return (
        <div
            className={`${styles.overlay} ${isExiting ? styles.exiting : ''}`}
            role="presentation"
            onClick={(e) => {
                if (e.target === e.currentTarget) void handleClose();
            }}
        >
            <div
                className={`${styles.modal} ${isExiting ? styles.exiting : ''}`}
                role="dialog"
                aria-modal="true"
                aria-label={file.original_name}
                tabIndex={-1}
                ref={modalRef}
            >
                <div className={styles.header}>
                    <div className={styles.titleBlock}>
                        <div className={styles.title} title={file.original_name}>
                            {file.original_name}
                        </div>
                        {hasUnsavedChanges && <span className={styles.unsavedDot} title="Unsaved changes" />}
                        <span className={styles.headerMeta}>{fileService.formatFileSize(effectiveSize)}</span>
                    </div>
                    {headerControls}
                </div>

                <div className={styles.content}>{renderBody()}</div>
            </div>
        </div>
    );
}
