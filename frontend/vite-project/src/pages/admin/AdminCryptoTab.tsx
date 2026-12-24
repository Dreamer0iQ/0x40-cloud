import { useCallback, useEffect, useRef, useState } from 'react';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import { wasmCrypto } from '../../utils/wasmCrypto';
import type {
    CryptoStatusResponse,
    JanitorReport,
    ManifestSyncResponse,
    PQKeypairGenerateResponse,
    StepUpCredentials,
} from '../../types/auth';
import { useAuth } from '../../contexts/useAuth';
import { useToast } from '../../contexts/useToast';
import StepUpModal from '../../elements/stepUpModal/StepUpModal';
import { extractErrorMessage } from './adminUtils';
import styles from './admin.module.scss';

const RESCUE_CMD = '0x40 rescue --source ./backend/storage --key recovery-kit.txt --out ./restored';

interface PendingCryptoStepUp {
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    run: (credentials: StepUpCredentials) => Promise<void>;
}

interface AdminCryptoTabProps {
    onCopy: (text: string, label: string) => Promise<void>;
    onStatsRefresh: () => void;
}

export default function AdminCryptoTab({ onCopy, onStatsRefresh }: AdminCryptoTabProps) {
    const { user, refreshUser } = useAuth();
    const { addToast } = useToast();
    const insecureWasmContext =
        wasmCrypto.isInsecureContext?.() ??
        (typeof window !== 'undefined' && window.isSecureContext === false);

    const [cryptoStatus, setCryptoStatus] = useState<CryptoStatusResponse | null>(null);
    const [cryptoLoading, setCryptoLoading] = useState(false);
    const [cryptoError, setCryptoError] = useState<string | null>(null);
    const [rotatingKek, setRotatingKek] = useState(false);

    const [pqPubKeyInput, setPqPubKeyInput] = useState('');
    const [savingPqKey, setSavingPqKey] = useState(false);
    const [generatingPqKey, setGeneratingPqKey] = useState(false);
    const [generatedKeypair, setGeneratedKeypair] = useState<PQKeypairGenerateResponse | null>(null);
    const [syncingManifest, setSyncingManifest] = useState(false);
    const [lastManifestSync, setLastManifestSync] = useState<ManifestSyncResponse | null>(null);
    const [pendingStepUp, setPendingStepUp] = useState<PendingCryptoStepUp | null>(null);

    const [runningJanitor, setRunningJanitor] = useState<'dry' | 'live' | null>(null);
    const [janitorReport, setJanitorReport] = useState<JanitorReport | null>(null);

    const recoveryUrlsRef = useRef<Set<string>>(new Set());
    const recoveryTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

    useEffect(() => {
        const urls = recoveryUrlsRef.current;
        const timers = recoveryTimersRef.current;
        return () => {
            for (const timer of timers) {
                clearTimeout(timer);
            }
            timers.clear();
            for (const url of urls) {
                window.URL.revokeObjectURL(url);
            }
            urls.clear();
        };
    }, []);

    const loadCryptoStatus = useCallback(async () => {
        try {
            setCryptoLoading(true);
            setCryptoError(null);
            const status = await adminService.getCryptoStatus();
            setCryptoStatus(status);
            setPqPubKeyInput(status.pq_recovery_public_key || '');
        } catch (err: unknown) {
            console.error('Failed to load crypto status:', err);
            setCryptoError(extractErrorMessage(err, 'Failed to load cryptographic status'));
        } finally {
            setCryptoLoading(false);
        }
    }, []);

    useEffect(() => {
        void loadCryptoStatus();
    }, [loadCryptoStatus]);

    const downloadRecoveryKit = (privateKey: string) => {
        const blob = new Blob([`${privateKey}\n`], { type: 'text/plain;charset=utf-8' });
        const url = window.URL.createObjectURL(blob);
        recoveryUrlsRef.current.add(url);
        const link = document.createElement('a');
        link.href = url;
        link.setAttribute('download', 'recovery-kit.txt');
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        const timer = setTimeout(() => {
            recoveryTimersRef.current.delete(timer);
            recoveryUrlsRef.current.delete(url);
            window.URL.revokeObjectURL(url);
        }, 5000);
        recoveryTimersRef.current.add(timer);
        addToast('Downloaded recovery-kit.txt', 'success');
    };

    const handleRotateKEK = () => {
        setPendingStepUp({
            title: 'Rotate Active File KEK',
            description:
                'Confirm your identity to rotate the active File KEK. New uploads will immediately use the new KEK epoch in O(1) time while historical KEKs remain stored so existing files stay readable.',
            confirmLabel: 'Rotate KEK',
            run: async (credentials) => {
                try {
                    setRotatingKek(true);
                    const res = await adminService.rotateKEK(credentials);
                    if (res.manifest_synced === true) {
                        addToast(
                            `Rotated active File KEK to epoch #${res.active_kek_id} and synced PQ recovery manifest`,
                            'success'
                        );
                    } else if (
                        res.manifest_synced === false &&
                        cryptoStatus?.pq_recovery_configured
                    ) {
                        addToast(
                            `Rotated active File KEK to epoch #${res.active_kek_id}, but PQ recovery manifest sync failed — click "Sync Manifest" manually`,
                            'warning'
                        );
                    } else {
                        addToast(`Rotated active File KEK to epoch #${res.active_kek_id}`, 'success');
                    }
                    setPendingStepUp(null);
                    await loadCryptoStatus();
                } finally {
                    setRotatingKek(false);
                }
            },
        });
    };

    const handleSavePQPublicKey = (e: React.FormEvent) => {
        e.preventDefault();
        const trimmed = pqPubKeyInput.trim();
        if (trimmed && !trimmed.startsWith('0x40_pqpub_')) {
            addToast('PQ recovery public key must start with "0x40_pqpub_"', 'warning');
            return;
        }
        setPendingStepUp({
            title: trimmed ? 'Save PQ Recovery Public Key' : 'Clear PQ Recovery Key',
            description: trimmed
                ? 'Confirm your identity to update the offline X25519 + ML-KEM-768 disaster recovery public key.'
                : 'Remove the configured PQ recovery public key? Future manifest syncs will be disabled until a new key is set.',
            confirmLabel: trimmed ? 'Save Key' : 'Clear Key',
            danger: !trimmed,
            run: async (credentials) => {
                try {
                    setSavingPqKey(true);
                    const updated = await adminService.setPQRecoveryPublicKey(trimmed, credentials);
                    setCryptoStatus(updated);
                    setPqPubKeyInput(updated.pq_recovery_public_key || '');
                    setGeneratedKeypair(null);
                    setPendingStepUp(null);
                    addToast(
                        trimmed ? 'PQ recovery public key saved' : 'PQ recovery public key cleared',
                        'success'
                    );
                } finally {
                    setSavingPqKey(false);
                }
            },
        });
    };

    const handleClearPQPublicKey = () => {
        setPendingStepUp({
            title: 'Clear PQ Recovery Key',
            description:
                'Remove the configured PQ recovery public key? Future manifest syncs will be disabled until a new key is set.',
            confirmLabel: 'Clear Key',
            danger: true,
            run: async (credentials) => {
                try {
                    setSavingPqKey(true);
                    const updated = await adminService.setPQRecoveryPublicKey('', credentials);
                    setCryptoStatus(updated);
                    setPqPubKeyInput('');
                    setGeneratedKeypair(null);
                    setPendingStepUp(null);
                    addToast('PQ recovery public key cleared', 'success');
                } finally {
                    setSavingPqKey(false);
                }
            },
        });
    };

    const handleGeneratePQKeypair = () => {
        const replacing = Boolean(cryptoStatus?.pq_recovery_configured);
        setPendingStepUp({
            title: replacing ? 'Replace PQ Recovery Keypair' : 'Generate PQ Recovery Keypair',
            description: replacing
                ? 'A PQ recovery public key is already configured. Confirm your identity to generate a new X25519 + ML-KEM-768 keypair locally in your browser and replace the server public key.'
                : 'Confirm your identity to generate a new X25519 + ML-KEM-768 keypair locally in your browser and register its public key on the server.',
            confirmLabel: replacing ? 'Replace Keypair' : 'Generate Keypair',
            danger: replacing,
            run: async (credentials) => {
                try {
                    setGeneratingPqKey(true);
                    const localKeypair = await wasmCrypto.generatePQKeypair();
                    const updatedStatus = await adminService.setPQRecoveryPublicKey(
                        localKeypair.publicKey,
                        credentials
                    );
                    setCryptoStatus(updatedStatus);
                    setPqPubKeyInput(localKeypair.publicKey);
                    setGeneratedKeypair({
                        public_key: localKeypair.publicKey,
                        private_key: localKeypair.privateKey,
                        fingerprint: localKeypair.fingerprint,
                    });
                    setPendingStepUp(null);
                    downloadRecoveryKit(localKeypair.privateKey);
                    addToast(
                        'Generated X25519 + ML-KEM-768 keypair locally in browser — only the public key was sent to the server',
                        'success'
                    );
                } finally {
                    setGeneratingPqKey(false);
                }
            },
        });
    };

    const handleSyncManifest = () => {
        setPendingStepUp({
            title: 'Sync Encrypted Recovery Manifest',
            description:
                'Confirm your identity to seal and write an updated _0x40/manifest.enc snapshot to storage.',
            confirmLabel: 'Sync Manifest',
            run: async (credentials) => {
                try {
                    setSyncingManifest(true);
                    const receipt = await adminService.syncManifest(credentials);
                    setLastManifestSync(receipt);
                    setPendingStepUp(null);
                    addToast(
                        `Synced ${receipt.object_key} (${receipt.files_count} files, ${receipt.versions_count} versions)`,
                        'success'
                    );
                    await loadCryptoStatus();
                } finally {
                    setSyncingManifest(false);
                }
            },
        });
    };

    const handleRunJanitor = async (dryRun: boolean) => {
        if (!dryRun) {
            setPendingStepUp({
                title: 'Run Storage Janitor',
                description:
                    'Confirm your identity to permanently purge expired trash items, orphaned encrypted blobs, and expired shares, tokens, and sessions.',
                confirmLabel: 'Run Janitor',
                danger: true,
                run: async (credentials) => {
                    try {
                        setRunningJanitor('live');
                        const report = await adminService.runJanitor(false, credentials);
                        setJanitorReport(report);
                        setPendingStepUp(null);
                        addToast(
                            `Janitor reclaimed ${fileService.formatFileSize(report.bytes_reclaimed)}`,
                            'success'
                        );
                        onStatsRefresh();
                    } finally {
                        setRunningJanitor(null);
                    }
                },
            });
            return;
        }
        try {
            setRunningJanitor('dry');
            const report = await adminService.runJanitor(true);
            setJanitorReport(report);
            addToast(`Dry run complete: ${report.orphans_found} orphan(s) found`, 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to run storage janitor'), 'error');
        } finally {
            setRunningJanitor(null);
        }
    };

    return (
        <div className={styles.stack}>
            {cryptoLoading && !cryptoStatus ? (
                <section className={styles.card}>
                    <div className={styles.stateNote} role="status" aria-live="polite">
                        Loading cryptographic posture...
                    </div>
                </section>
            ) : cryptoError && !cryptoStatus ? (
                <section className={styles.card}>
                    <div className={styles.errorBanner} role="alert">
                        <span>{cryptoError}</span>
                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => void loadCryptoStatus()}
                        >
                            Retry
                        </button>
                    </div>
                </section>
            ) : null}

            {/* 1. Cryptographic Posture & Key Rotation */}
            {cryptoStatus && (
                <section className={styles.card}>
                    <div className={styles.cardHeader}>
                        <div>
                            <h2>Cryptographic Posture &amp; Key Rotation</h2>
                            <p>
                                Envelope encryption primitives and instant O(1) active File KEK rotation.
                            </p>
                        </div>
                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            style={{ borderColor: 'rgba(217, 155, 38, 0.4)' }}
                            onClick={() => void handleRotateKEK()}
                            disabled={rotatingKek}
                        >
                            <span className={`${styles.dot} ${styles.dotWarn}`} aria-hidden="true" />
                            <span>{rotatingKek ? 'Rotating...' : 'Rotate File KEK'}</span>
                        </button>
                    </div>

                    <dl className={styles.specList}>
                        <div className={styles.specRow}>
                            <dt>
                                <span className={styles.specKey}>Active File KEK</span>
                                <span className={styles.specHint}>
                                    {cryptoStatus.total_kek_versions} total version
                                    {cryptoStatus.total_kek_versions === 1 ? '' : 's'}
                                </span>
                            </dt>
                            <dd className={styles.specMono}>KEK #{cryptoStatus.active_kek_id}</dd>
                        </div>
                        <div className={styles.specRow}>
                            <dt>
                                <span className={styles.specKey}>At-Rest Encryption</span>
                                <span className={styles.specHint}>Per-file DEK envelope</span>
                            </dt>
                            <dd className={styles.specMono}>{cryptoStatus.at_rest_cipher}</dd>
                        </div>
                        <div className={styles.specRow}>
                            <dt>
                                <span className={styles.specKey}>Transport TLS</span>
                                <span className={styles.specHint}>Transport key exchange</span>
                            </dt>
                            <dd className={styles.specMono}>{cryptoStatus.tls_pqc_group}</dd>
                        </div>
                        <div className={styles.specRow}>
                            <dt>
                                <span className={styles.specKey}>Hybrid KEM</span>
                                <span className={styles.specHint}>Offline PQ Drop-Box &amp; rescue</span>
                            </dt>
                            <dd className={styles.specMono}>{cryptoStatus.hybrid_kem}</dd>
                        </div>
                    </dl>

                    <div className={styles.tableSectionDivider}>
                        <div className={styles.tableWrapper}>
                            <table className={styles.compactTable}>
                                <thead>
                                    <tr>
                                        <th>Epoch</th>
                                        <th>Status</th>
                                        <th>Created</th>
                                        <th>Rotated</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {(cryptoStatus.kek_versions || []).map((k) => (
                                        <tr key={k.kek_id}>
                                            <td>
                                                <code className={styles.monoInline}>#{k.kek_id}</code>
                                            </td>
                                            <td>
                                                <span
                                                    className={`${styles.statusInline} ${!k.is_active ? styles.statusMuted : ''}`}
                                                >
                                                    <span
                                                        className={`${styles.dot} ${k.is_active ? styles.dotSuccess : styles.dotHollow}`}
                                                    />
                                                    {k.is_active ? 'Active' : 'Retired'}
                                                </span>
                                            </td>
                                            <td className={styles.tabularCell}>
                                                {new Date(k.created_at).toLocaleString()}
                                            </td>
                                            <td className={styles.tabularCell}>
                                                {k.rotated_at
                                                    ? new Date(k.rotated_at).toLocaleString()
                                                    : '—'}
                                            </td>
                                        </tr>
                                    ))}
                                    {(!cryptoStatus.kek_versions ||
                                        cryptoStatus.kek_versions.length === 0) && (
                                        <tr>
                                            <td colSpan={4} className={styles.emptyTable}>
                                                No KEK epochs recorded yet.
                                            </td>
                                        </tr>
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>
            )}

            {/* 2. PQ Disaster Recovery (_0x40/manifest.enc) */}
            {cryptoStatus && (
                <section className={styles.card}>
                    <div className={styles.cardHeader}>
                        <div>
                            <div className={styles.titleInline}>
                                <h2>PQ Disaster Recovery</h2>
                                <code className={styles.monoTag}>_0x40/manifest.enc</code>
                                <span
                                    className={`${styles.statusInline} ${!cryptoStatus.pq_recovery_configured ? styles.statusMuted : ''}`}
                                >
                                    <span
                                        className={`${styles.dot} ${cryptoStatus.pq_recovery_configured ? styles.dotSuccess : styles.dotHollow}`}
                                    />
                                    {cryptoStatus.pq_recovery_configured
                                        ? 'Configured'
                                        : 'Not configured'}
                                </span>
                            </div>
                            <p>
                                Seal an encrypted snapshot of file metadata, versions, and KEKs to an
                                offline X25519 + ML-KEM-768 public key. Browser-side WebAssembly key
                                generation protects against leaked storage/S3/DB dumps and passive
                                server access; defending against a root-compromised server requires
                                generating keys offline with <code>0x40 keygen</code>.
                            </p>
                        </div>
                        <button
                            type="button"
                            className={styles.primaryBtn}
                            onClick={() => void handleSyncManifest()}
                            disabled={!cryptoStatus.pq_recovery_configured || syncingManifest}
                        >
                            {syncingManifest ? 'Syncing...' : 'Sync Manifest'}
                        </button>
                    </div>

                    <div className={styles.inlineSpecBar}>
                        <div className={styles.inlineSpecItem}>
                            <span className={styles.inlineSpecLabel}>Fingerprint</span>
                            <code className={styles.inlineSpecMono}>
                                {cryptoStatus.pq_recovery_fingerprint || '—'}
                            </code>
                        </div>
                        <div className={styles.inlineSpecItem}>
                            <span className={styles.inlineSpecLabel}>Size</span>
                            <span className={styles.inlineSpecVal}>
                                {cryptoStatus.manifest_exists
                                    ? fileService.formatFileSize(cryptoStatus.manifest_size)
                                    : 'Not synced'}
                            </span>
                        </div>
                        <div className={styles.inlineSpecItem}>
                            <span className={styles.inlineSpecLabel}>Last synced</span>
                            <span className={styles.inlineSpecVal}>
                                {cryptoStatus.manifest_updated_at
                                    ? new Date(cryptoStatus.manifest_updated_at).toLocaleString()
                                    : 'Never'}
                            </span>
                        </div>
                    </div>

                    <div className={styles.cardBody}>
                        {insecureWasmContext && (
                            <div className={styles.insecureContextBanner} role="alert">
                                <strong>Insecure HTTP connection detected:</strong> Browser{' '}
                                <code>SubtleCrypto</code> is disabled in non-HTTPS contexts, so SHA-384
                                integrity verification (SRI) of the WebAssembly key generation module
                                cannot be enforced. Switch to HTTPS or generate keys offline with{' '}
                                <code>0x40 keygen</code>.
                            </div>
                        )}

                        {lastManifestSync && (
                            <div className={styles.syncReceipt}>
                                <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                <span>
                                    Synced <code className={styles.monoInline}>{lastManifestSync.object_key}</code>{' '}
                                    ({fileService.formatFileSize(lastManifestSync.size)}) —{' '}
                                    {lastManifestSync.files_count} files, {lastManifestSync.versions_count}{' '}
                                    versions, {lastManifestSync.keks_count} KEKs · fp:
                                    <code className={styles.monoInline}>{lastManifestSync.fingerprint}</code>
                                </span>
                            </div>
                        )}

                        {generatedKeypair && (
                            <div className={styles.secretRevealBox}>
                                <div className={styles.secretRevealHeader}>
                                    <div className={styles.titleInline}>
                                        <span className={styles.secretRevealTitle}>
                                            One-Time Recovery Private Key
                                        </span>
                                        <code className={styles.monoTag}>
                                            fp:{generatedKeypair.fingerprint}
                                        </code>
                                    </div>
                                    <button
                                        type="button"
                                        className={styles.smallSecondaryBtn}
                                        onClick={() => setGeneratedKeypair(null)}
                                    >
                                        I&apos;ve Saved It
                                    </button>
                                </div>
                                <div className={styles.wasmLocalBadge}>
                                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                    </svg>
                                    <span>
                                        Generated in your browser via WebAssembly — protects against leaked storage/S3/DB dumps and passive server access. Defending against a root-compromised server requires generating keys offline with <code>0x40 keygen</code>.
                                    </span>
                                </div>
                                <p className={styles.secretWarn}>
                                    Store this private key offline right now. Only the public key (<code>0x40_pqpub_...</code>) was uploaded to the server — this secret will never be shown again.
                                </p>
                                <code className={styles.secretCodeBlock}>
                                    {generatedKeypair.private_key}
                                </code>
                                <div className={styles.inlineActions}>
                                    <button
                                        type="button"
                                        className={styles.primaryBtn}
                                        onClick={() =>
                                            void onCopy(
                                                generatedKeypair.private_key,
                                                'Recovery private key'
                                            )
                                        }
                                    >
                                        Copy Secret
                                    </button>
                                    <button
                                        type="button"
                                        className={styles.secondaryBtn}
                                        onClick={() =>
                                            downloadRecoveryKit(generatedKeypair.private_key)
                                        }
                                    >
                                        Download recovery-kit.txt
                                    </button>
                                </div>
                            </div>
                        )}

                        <form className={styles.pqKeyForm} onSubmit={handleSavePQPublicKey}>
                            <div className={styles.field}>
                                <label htmlFor="pq-recovery-pub">
                                    Offline PQ Public Key <span className={styles.fieldHintMono}>0x40_pqpub_...</span>
                                </label>
                                <textarea
                                    id="pq-recovery-pub"
                                    className={styles.monoTextarea}
                                    rows={3}
                                    spellCheck={false}
                                    placeholder="Paste offline-generated 0x40_pqpub_... public key, or click Generate PQ Keypair"
                                    value={pqPubKeyInput}
                                    onChange={(e) => setPqPubKeyInput(e.target.value)}
                                />
                            </div>
                            <div className={styles.inlineActions}>
                                <button
                                    type="submit"
                                    className={styles.primaryBtn}
                                    disabled={savingPqKey || generatingPqKey}
                                >
                                    {savingPqKey ? 'Saving...' : 'Save Key'}
                                </button>
                                <button
                                    type="button"
                                    className={styles.secondaryBtn}
                                    onClick={() => void handleGeneratePQKeypair()}
                                    disabled={generatingPqKey || savingPqKey}
                                >
                                    {generatingPqKey ? 'Generating in browser...' : 'Generate PQ Keypair'}
                                </button>
                                {cryptoStatus.pq_recovery_configured && (
                                    <button
                                        type="button"
                                        className={styles.dangerGhostBtnMd}
                                        onClick={() => void handleClearPQPublicKey()}
                                        disabled={savingPqKey || generatingPqKey}
                                    >
                                        Clear
                                    </button>
                                )}
                            </div>
                        </form>
                    </div>

                    <div className={styles.commandBar}>
                        <span className={styles.commandLabel}>Offline Disaster Recovery Command</span>
                        <div className={styles.commandRow}>
                            <code className={styles.commandCode}>{RESCUE_CMD}</code>
                            <button
                                type="button"
                                className={styles.smallSecondaryBtn}
                                onClick={() => void onCopy(RESCUE_CMD, 'Rescue command')}
                            >
                                Copy
                            </button>
                        </div>
                        <p className={styles.commandHint}>
                            For S3 storage, pass <code>--s3</code> instead of <code>--source</code>; for Docker / All-in-One deployments, point <code>--source</code> to your mounted storage volume.
                        </p>
                    </div>
                </section>
            )}

            {/* 3. Storage Janitor & Orphan GC */}
            <section className={styles.card}>
                <div className={styles.cardHeader}>
                    <div>
                        <h2>Storage Janitor &amp; Orphan GC</h2>
                        <p>
                            Purge expired trash files, reclaim orphaned storage blobs, and clean expired
                            shares, tokens, and sessions.
                        </p>
                    </div>
                    <div className={styles.inlineActions}>
                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => void handleRunJanitor(true)}
                            disabled={runningJanitor !== null}
                        >
                            {runningJanitor === 'dry' ? 'Scanning...' : 'Dry Run'}
                        </button>
                        <button
                            type="button"
                            className={styles.primaryBtn}
                            onClick={() => void handleRunJanitor(false)}
                            disabled={runningJanitor !== null}
                        >
                            {runningJanitor === 'live' ? 'Running...' : 'Run Janitor'}
                        </button>
                    </div>
                </div>

                {janitorReport ? (
                    <div className={styles.reportSection}>
                        <div className={styles.reportBar}>
                            <span className={styles.statusInline}>
                                <span
                                    className={`${styles.dot} ${janitorReport.dry_run ? styles.dotWarn : styles.dotSuccess}`}
                                />
                                {janitorReport.dry_run ? 'Dry Run Preview' : 'Executed'}
                            </span>
                            <span className={styles.reportMeta}>
                                Ran {new Date(janitorReport.ran_at).toLocaleString()} ·{' '}
                                {janitorReport.duration_ms} ms
                            </span>
                        </div>

                        <dl className={styles.specList}>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Trashed Purged</span>
                                </dt>
                                <dd className={styles.specMono}>{janitorReport.trashed_purged}</dd>
                            </div>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Orphans Found</span>
                                </dt>
                                <dd className={styles.specMono}>{janitorReport.orphans_found}</dd>
                            </div>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Orphans Deleted</span>
                                </dt>
                                <dd className={styles.specMono}>{janitorReport.orphans_deleted}</dd>
                            </div>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Bytes Reclaimed</span>
                                </dt>
                                <dd className={styles.specMono}>
                                    {fileService.formatFileSize(janitorReport.bytes_reclaimed)}
                                </dd>
                            </div>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Expired Shares</span>
                                </dt>
                                <dd className={styles.specMono}>
                                    {janitorReport.expired_shares_deleted}
                                </dd>
                            </div>
                            <div className={styles.specRow}>
                                <dt>
                                    <span className={styles.specKey}>Expired Tokens / Sessions</span>
                                </dt>
                                <dd className={styles.specMono}>
                                    {janitorReport.expired_tokens_deleted} /{' '}
                                    {janitorReport.expired_sessions_deleted}
                                </dd>
                            </div>
                        </dl>
                    </div>
                ) : (
                    <div className={styles.stateNote}>
                        Run a dry-run preview to inspect reclaimable blobs before purging.
                    </div>
                )}
            </section>

            <StepUpModal
                isOpen={Boolean(pendingStepUp)}
                title={pendingStepUp?.title ?? ''}
                description={pendingStepUp?.description ?? ''}
                confirmLabel={pendingStepUp?.confirmLabel ?? 'Confirm'}
                danger={pendingStepUp?.danger}
                hasLocalPassword={user?.has_local_password}
                totpEnabled={user?.totp_enabled}
                onConfirm={async (credentials) => {
                    if (!pendingStepUp) return;
                    await pendingStepUp.run(credentials);
                }}
                onCancel={() => setPendingStepUp(null)}
                onRequires2FA={() => void refreshUser()}
            />
        </div>
    );
}
