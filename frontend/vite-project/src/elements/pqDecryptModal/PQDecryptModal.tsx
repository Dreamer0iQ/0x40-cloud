import {
    lazy,
    Suspense,
    useCallback,
    useEffect,
    useRef,
    useState,
    type ChangeEvent,
    type DragEvent,
} from 'react';
import api from '../../api/axios';
import { fileService } from '../../services/fileService';
import type { FileMetadata } from '../../types/file';
import { wasmCrypto } from '../../utils/wasmCrypto';
import { posixShellQuote } from '../../utils/shellQuote';
import { copyTextToClipboard } from '../../utils/clipboard';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import {
    classifyDecryptedPreview,
    type DecryptedPreviewKind,
} from '../../utils/previewSafety';
import { useToast } from '../../contexts/useToast';
import styles from './pqDecryptModal.module.scss';

const PdfViewer = lazy(() => import('../filePreview/PdfViewer'));

export interface PQDecryptModalProps {
    file: FileMetadata;
    onClose: () => void;
}

interface DecryptedResult {
    blob: Blob;
    blobUrl: string;
    sha256: string;
    shaVerified: boolean;
    shaMismatch: boolean;
    expectedSha256?: string;
    filename: string;
    mimeType: string;
    size: number;
    previewKind: DecryptedPreviewKind;
    textPreview?: string;
}

const PQ_SECRET_REGEX = /0x40_pqsec_[A-Za-z0-9_-]+/;
const MAX_TEXT_PREVIEW_BYTES = 2 * 1024 * 1024; // 2 MiB text preview limit
const MAX_BROWSER_DECRYPT_BYTES = 100 * 1024 * 1024; // 100 MiB hard cap for in-browser WASM decryption
const MAX_KEY_FILE_BYTES = 64 * 1024; // 64 KiB cap for uploaded recovery key files

function stripEncSuffix(name: string): string {
    const stripped = name.endsWith('.0x40enc') ? name.slice(0, -'.0x40enc'.length) : name;
    return stripped || 'decrypted.bin';
}

export default function PQDecryptModal({ file, onClose }: PQDecryptModalProps) {
    const { addToast } = useToast();

    // Private key stays strictly in component memory and is wiped on unmount.
    const [secretKey, setSecretKey] = useState('');
    const [showKey, setShowKey] = useState(false);
    const [loadedFromFile, setLoadedFromFile] = useState<string | null>(null);
    const [isDraggingKey, setIsDraggingKey] = useState(false);

    const [stage, setStage] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [decrypted, setDecrypted] = useState<DecryptedResult | null>(null);
    const [copiedCmd, setCopiedCmd] = useState(false);

    const modalRef = useRef<HTMLDivElement>(null);
    const keyFileInputRef = useRef<HTMLInputElement>(null);
    const blobUrlRef = useRef<string | null>(null);
    const abortControllerRef = useRef<AbortController | null>(null);
    const mountedRef = useRef(true);

    const cleanName = stripEncSuffix(file.original_name);
    const encryptedFilename = file.original_name.endsWith('.0x40enc')
        ? file.original_name
        : `${file.original_name}.0x40enc`;
    const isTooLargeForBrowser = file.size > MAX_BROWSER_DECRYPT_BYTES;
    const cliDecryptCommand = [
        '0x40 decrypt',
        `--key ${posixShellQuote('recovery-kit.txt')}`,
        ...(file.object_key ? [`--object-key ${posixShellQuote(file.object_key)}`] : []),
        posixShellQuote(encryptedFilename),
        posixShellQuote(cleanName),
    ].join(' ');

    const handleCloseAndWipe = useCallback(() => {
        if (stage !== null) return;
        abortControllerRef.current?.abort();
        abortControllerRef.current = null;
        setSecretKey('');
        setLoadedFromFile(null);
        if (blobUrlRef.current) {
            window.URL.revokeObjectURL(blobUrlRef.current);
            blobUrlRef.current = null;
        }
        setDecrypted(null);
        onClose();
    }, [stage, onClose]);

    useDialogA11y({
        isOpen: true,
        containerRef: modalRef,
        onClose: handleCloseAndWipe,
        closeOnEscape: stage === null,
    });

    // Always abort in-flight downloads, revoke decrypted object URL, and prevent late updates on unmount.
    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
            abortControllerRef.current?.abort();
            abortControllerRef.current = null;
            if (blobUrlRef.current) {
                window.URL.revokeObjectURL(blobUrlRef.current);
                blobUrlRef.current = null;
            }
        };
    }, []);

    const handleCopyCliCommand = async () => {
        const ok = await copyTextToClipboard(cliDecryptCommand);
        if (ok) {
            setCopiedCmd(true);
            addToast('CLI decrypt command copied', 'success');
            setTimeout(() => {
                if (mountedRef.current) setCopiedCmd(false);
            }, 2000);
        } else {
            addToast('Failed to copy command', 'error');
        }
    };

    const handleDownloadCiphertext = () => {
        void fileService.downloadFile(file.id, encryptedFilename);
    };

    const loadKeyFile = async (keyFile: File) => {
        if (keyFile.size > MAX_KEY_FILE_BYTES) {
            setError('Recovery key file exceeds the 64 KiB size limit. Please select recovery-kit.txt.');
            return;
        }
        try {
            const text = await keyFile.text();
            if (!mountedRef.current) return;
            const match = text.match(PQ_SECRET_REGEX);
            if (!match) {
                setError(`No "0x40_pqsec_..." private key found in ${keyFile.name}.`);
                return;
            }
            setSecretKey(match[0]);
            setLoadedFromFile(keyFile.name);
            setError(null);
        } catch {
            if (mountedRef.current) {
                setError('Failed to read recovery key file.');
            }
        }
    };

    const handleKeyFileChange = (e: ChangeEvent<HTMLInputElement>) => {
        const picked = e.target.files?.[0];
        if (picked) {
            void loadKeyFile(picked);
        }
        e.target.value = '';
    };

    const handleKeyDrop = (e: DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        setIsDraggingKey(false);
        const picked = e.dataTransfer.files?.[0];
        if (picked) {
            void loadKeyFile(picked);
        }
    };

    const handleDecrypt = async () => {
        if (isTooLargeForBrowser) {
            setError(
                `Files larger than ${fileService.formatFileSize(MAX_BROWSER_DECRYPT_BYTES)} cannot be decrypted in browser RAM. Use the 0x40 decrypt CLI command instead.`
            );
            return;
        }

        const trimmedKey = secretKey.trim();
        const extracted = trimmedKey.match(PQ_SECRET_REGEX)?.[0] || trimmedKey;
        if (!extracted.startsWith('0x40_pqsec_')) {
            setError('Please enter a valid 0x40_pqsec_... offline private key or drop recovery-kit.txt.');
            return;
        }

        abortControllerRef.current?.abort();
        const controller = new AbortController();
        abortControllerRef.current = controller;

        setError(null);
        setStage('Downloading encrypted ciphertext...');

        let ctBytes: Uint8Array | null = null;
        let decryptedPlain: Uint8Array<ArrayBuffer> | null = null;

        try {
            const resp = await api.get<ArrayBuffer>(
                `/files/${encodeURIComponent(file.id)}/download`,
                { responseType: 'arraybuffer', signal: controller.signal }
            );

            if (!mountedRef.current || controller.signal.aborted) {
                return;
            }

            if (resp.data.byteLength > MAX_BROWSER_DECRYPT_BYTES) {
                throw new Error(
                    `Encrypted payload (${fileService.formatFileSize(resp.data.byteLength)}) exceeds the 100 MiB browser WASM memory cap. Use the 0x40 decrypt CLI instead.`
                );
            }

            const headerObjKey =
                typeof resp.headers?.['x-0x40-object-key'] === 'string'
                    ? resp.headers['x-0x40-object-key']
                    : undefined;
            const objectKey = file.object_key || headerObjKey || '';
            if (!objectKey) {
                throw new Error('Missing object_key metadata required to verify 0X40V2 header AAD.');
            }

            setStage('Decrypting locally via WebAssembly (X25519 + ML-KEM-768)...');
            ctBytes = new Uint8Array(resp.data);
            const result = await wasmCrypto.decryptPQFile(ctBytes, extracted, objectKey, {
                transferInput: true,
            });
            decryptedPlain = result.plaintext;

            if (!mountedRef.current || controller.signal.aborted) {
                return;
            }

            // Compare decrypted SHA-256 against server-stored (potentially uploader-asserted) hash.
            // Never refuse to decrypt/save an AEAD-authenticated payload solely due to an untrusted hash mismatch.
            const expectedSha = (file.sha256 || '').trim().toLowerCase();
            const actualSha = result.sha256.trim().toLowerCase();
            const shaVerified = Boolean(expectedSha) && expectedSha === actualSha;
            const shaMismatch = Boolean(expectedSha) && expectedSha !== actualSha;

            const plainSize = decryptedPlain.byteLength;
            const { kind: previewKind, blobMime } = classifyDecryptedPreview(
                cleanName,
                file.mime_type,
                decryptedPlain
            );
            const blob = new Blob([decryptedPlain], { type: blobMime });

            let textPreview: string | undefined;
            if (previewKind === 'text' && plainSize <= MAX_TEXT_PREVIEW_BYTES) {
                textPreview = new TextDecoder('utf-8', { fatal: false }).decode(decryptedPlain);
            }

            if (!mountedRef.current || controller.signal.aborted) {
                return;
            }

            if (blobUrlRef.current) {
                window.URL.revokeObjectURL(blobUrlRef.current);
            }
            const blobUrl = window.URL.createObjectURL(blob);
            blobUrlRef.current = blobUrl;

            // Wipe raw key text after successful decryption so it doesn't linger in DOM inputs.
            setSecretKey('');
            setLoadedFromFile(null);

            setDecrypted({
                blob,
                blobUrl,
                sha256: actualSha,
                shaVerified,
                shaMismatch,
                expectedSha256: expectedSha || undefined,
                filename: cleanName,
                mimeType: blobMime,
                size: plainSize,
                previewKind,
                textPreview,
            });
        } catch (err: unknown) {
            if (!mountedRef.current || controller.signal.aborted || fileService.isAbortError(err)) {
                return;
            }
            const msg =
                (err as { response?: { data?: { error?: string } }; message?: string })?.response?.data
                    ?.error ||
                (err as { message?: string })?.message ||
                'Decryption failed. Verify that you supplied the matching offline private key.';
            setError(msg);
        } finally {
            try {
                ctBytes?.fill(0);
            } catch {
                // Buffer may be detached after Worker transfer
            }
            decryptedPlain?.fill(0);
            if (abortControllerRef.current === controller) {
                abortControllerRef.current = null;
            }
            if (mountedRef.current) {
                setStage(null);
            }
        }
    };

    const handleSaveDecrypted = () => {
        if (!decrypted) return;
        const link = document.createElement('a');
        link.href = decrypted.blobUrl;
        link.setAttribute('download', decrypted.filename);
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        addToast(`Saved "${decrypted.filename}"`, 'success');
    };

    const isWide = Boolean(decrypted && decrypted.previewKind !== 'binary');

    return (
        <div
            className={styles.overlay}
            onClick={() => {
                if (stage === null) handleCloseAndWipe();
            }}
            role="presentation"
        >
            <div
                ref={modalRef}
                className={`${styles.modal} ${isWide ? styles.modalWide : ''}`}
                role="dialog"
                aria-modal="true"
                aria-label={`Decrypt ${file.original_name}`}
                onClick={(e) => e.stopPropagation()}
            >
                <div className={styles.header}>
                    <div className={styles.titleBlock}>
                        <span className={styles.eyebrow}>In-Browser PQ Decryptor · WASM</span>
                        <h2 title={file.original_name}>{cleanName}</h2>
                    </div>
                    <button
                        type="button"
                        className={styles.closeBtn}
                        onClick={handleCloseAndWipe}
                        disabled={stage !== null}
                        aria-label="Close decryptor"
                    >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                            <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                    </button>
                </div>

                <div className={styles.body}>
                    <dl className={styles.metaBar}>
                        <div className={styles.metaCell}>
                            <dt>PQ Fingerprint</dt>
                            <dd title={file.pq_key_fingerprint || ''}>
                                {file.pq_key_fingerprint || '—'}
                            </dd>
                        </div>
                        <div className={styles.metaCell}>
                            <dt>Object Key</dt>
                            <dd title={file.object_key || ''}>
                                {file.object_key || 'Resolved from download header'}
                            </dd>
                        </div>
                        <div className={styles.metaCell}>
                            <dt>Size</dt>
                            <dd>{fileService.formatFileSize(file.size)}</dd>
                        </div>
                    </dl>

                    {(wasmCrypto.isInsecureContext?.() ??
                        (typeof window !== 'undefined' && window.isSecureContext === false)) && (
                        <div className={styles.insecureContextBanner} role="alert">
                            <strong>Insecure HTTP connection detected:</strong> Browser{' '}
                            <code>SubtleCrypto</code> is disabled in non-HTTPS contexts, so SHA-384
                            integrity verification (SRI) of the WebAssembly decryption module cannot be
                            enforced. Switch to HTTPS or use the offline <code>0x40 decrypt</code> CLI.
                        </div>
                    )}

                    {!decrypted ? (
                        isTooLargeForBrowser ? (
                            <>
                                <div className={styles.warnBanner} role="alert">
                                    <div>
                                        <strong>File exceeds the 100 MiB browser WASM limit ({fileService.formatFileSize(file.size)}).</strong>{' '}
                                        To prevent tab out-of-memory crashes, download the encrypted file and decrypt it locally with the streaming <code>0x40 decrypt</code> CLI:
                                    </div>
                                    <div className={styles.cliBlock}>
                                        <pre className={styles.cliCommand}>{cliDecryptCommand}</pre>
                                        <div className={styles.cliActions}>
                                            <button
                                                type="button"
                                                className={styles.secondaryBtn}
                                                onClick={() => void handleCopyCliCommand()}
                                            >
                                                {copiedCmd ? 'Copied CLI command' : 'Copy 0x40 decrypt command'}
                                            </button>
                                            <button
                                                type="button"
                                                className={styles.primaryBtn}
                                                onClick={handleDownloadCiphertext}
                                            >
                                                Download encrypted file
                                            </button>
                                        </div>
                                    </div>
                                </div>

                                <div className={styles.footer}>
                                    <button
                                        type="button"
                                        className={styles.secondaryBtn}
                                        onClick={handleCloseAndWipe}
                                    >
                                        Close
                                    </button>
                                </div>
                            </>
                        ) : (
                            <>
                                <div
                                    className={`${styles.keyBox} ${isDraggingKey ? styles.keyBoxDragging : ''}`}
                                    onDragOver={(e) => {
                                        e.preventDefault();
                                        setIsDraggingKey(true);
                                    }}
                                    onDragLeave={() => setIsDraggingKey(false)}
                                    onDrop={handleKeyDrop}
                                >
                                    <div className={styles.keyBoxHeader}>
                                        <label htmlFor="pq-secret-input">
                                            Offline Private Key <code>0x40_pqsec_...</code>
                                        </label>
                                        <div className={styles.keyBoxTools}>
                                            <button
                                                type="button"
                                                className={styles.inlineLinkBtn}
                                                onClick={() => setShowKey((prev) => !prev)}
                                                aria-pressed={showKey}
                                            >
                                                {showKey ? 'Hide' : 'Show'}
                                            </button>
                                            <button
                                                type="button"
                                                className={styles.pickFileBtn}
                                                onClick={() => keyFileInputRef.current?.click()}
                                                disabled={stage !== null}
                                            >
                                                Load recovery-kit.txt
                                            </button>
                                            <input
                                                ref={keyFileInputRef}
                                                type="file"
                                                accept=".txt,.key,.pem,text/plain"
                                                className={styles.hiddenInput}
                                                tabIndex={-1}
                                                aria-hidden="true"
                                                onChange={handleKeyFileChange}
                                            />
                                        </div>
                                    </div>

                                    {showKey ? (
                                        <textarea
                                            id="pq-secret-input"
                                            className={styles.keyTextarea}
                                            rows={3}
                                            spellCheck={false}
                                            autoComplete="off"
                                            placeholder="Paste 0x40_pqsec_... private key or drop recovery-kit.txt here"
                                            value={secretKey}
                                            onChange={(e) => {
                                                setSecretKey(e.target.value);
                                                setLoadedFromFile(null);
                                            }}
                                            disabled={stage !== null}
                                            autoFocus
                                        />
                                    ) : (
                                        <input
                                            id="pq-secret-input"
                                            type="password"
                                            className={styles.keyInput}
                                            autoComplete="off"
                                            spellCheck={false}
                                            placeholder="Paste 0x40_pqsec_... private key or drop recovery-kit.txt here"
                                            value={secretKey}
                                            onChange={(e) => {
                                                setSecretKey(e.target.value);
                                                setLoadedFromFile(null);
                                            }}
                                            disabled={stage !== null}
                                            autoFocus
                                        />
                                    )}

                                    <div className={styles.keyHintRow}>
                                        {loadedFromFile ? (
                                            <span className={styles.loadedFileNote}>
                                                <span className={styles.dotSuccess} aria-hidden="true" />
                                                Extracted private key from <code>{loadedFromFile}</code>
                                            </span>
                                        ) : (
                                            <span>
                                                Key stays in browser memory and is wiped on close — protects against leaked storage/S3/DB dumps and passive server access. Defending against a root-compromised server requires the offline <code>0x40 decrypt</code> CLI.
                                            </span>
                                        )}
                                    </div>
                                </div>

                                {error && (
                                    <div className={styles.errorBanner} role="alert">
                                        {error}
                                    </div>
                                )}

                                {stage && (
                                    <div className={styles.stageBar} role="status" aria-live="polite">
                                        <span className={styles.dotCobalt} aria-hidden="true" />
                                        <span>{stage}</span>
                                    </div>
                                )}

                                <div className={styles.footer}>
                                    <button
                                        type="button"
                                        className={styles.secondaryBtn}
                                        onClick={handleCloseAndWipe}
                                        disabled={stage !== null}
                                    >
                                        Cancel
                                    </button>
                                    <button
                                        type="button"
                                        className={styles.primaryBtn}
                                        onClick={() => void handleDecrypt()}
                                        disabled={stage !== null || !secretKey.trim()}
                                    >
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                            <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                                        </svg>
                                        <span>{stage ? 'Decrypting...' : 'Decrypt in browser'}</span>
                                    </button>
                                </div>
                            </>
                        )
                    ) : (
                        <>
                            <div className={styles.verifiedStrip}>
                                <div className={styles.verifiedLeft}>
                                    <span className={styles.dotSuccess} aria-hidden="true" />
                                    <span>
                                        {decrypted.shaVerified
                                            ? 'Decrypted locally · SHA-256 verified'
                                            : 'Decrypted locally · AES-GCM authenticated'}
                                    </span>
                                </div>
                                <code className={styles.verifiedSha} title={decrypted.sha256}>
                                    {decrypted.sha256.slice(0, 12)}…{decrypted.sha256.slice(-8)}
                                </code>
                            </div>

                            {decrypted.shaMismatch && (
                                <div className={styles.shaMismatchBanner} role="alert">
                                    <strong>SHA-256 mismatch:</strong> AEAD integrity verified, but the uploader-asserted SHA-256 does not match the decrypted bytes.
                                    {decrypted.expectedSha256 && (
                                        <span className={styles.shaCompare}>
                                            Asserted <code>{decrypted.expectedSha256.slice(0, 12)}…</code> vs decrypted{' '}
                                            <code>{decrypted.sha256.slice(0, 12)}…</code>.
                                        </span>
                                    )}
                                </div>
                            )}

                            <div className={styles.previewStage}>
                                {decrypted.previewKind === 'image' && (
                                    <img
                                        src={decrypted.blobUrl}
                                        alt={decrypted.filename}
                                        className={styles.previewImage}
                                    />
                                )}
                                {decrypted.previewKind === 'pdf' && (
                                    <Suspense fallback={<div className={styles.stageBar}>Loading PDF renderer...</div>}>
                                        <PdfViewer
                                            data={decrypted.blob}
                                            title={decrypted.filename}
                                            onDownload={handleSaveDecrypted}
                                            compact
                                        />
                                    </Suspense>
                                )}
                                {decrypted.previewKind === 'text' && decrypted.textPreview !== undefined && (
                                    <pre className={styles.previewText}>{decrypted.textPreview}</pre>
                                )}
                                {(decrypted.previewKind === 'binary' ||
                                    (decrypted.previewKind === 'text' && decrypted.textPreview === undefined)) && (
                                    <div className={styles.binaryReady}>
                                        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                                            <polyline points="13 2 13 9 20 9" />
                                        </svg>
                                        <span className={styles.binaryName}>{decrypted.filename}</span>
                                        <span className={styles.binarySub}>
                                            {fileService.formatFileSize(decrypted.size)} · Ready to save locally
                                        </span>
                                    </div>
                                )}
                            </div>

                            <div className={styles.footer}>
                                <button
                                    type="button"
                                    className={styles.secondaryBtn}
                                    onClick={handleCloseAndWipe}
                                >
                                    Close &amp; wipe memory
                                </button>
                                <button
                                    type="button"
                                    className={styles.primaryBtn}
                                    onClick={handleSaveDecrypted}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                        <polyline points="7 10 12 15 17 10" />
                                        <line x1="12" y1="15" x2="12" y2="3" />
                                    </svg>
                                    <span>Save decrypted file</span>
                                </button>
                            </div>
                        </>
                    )}
                </div>
            </div>
        </div>
    );
}
