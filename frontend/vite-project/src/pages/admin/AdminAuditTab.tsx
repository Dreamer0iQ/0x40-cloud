import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import type { AuditLogEntry, AuditVerifyResponse } from '../../types/auth';
import { useToast } from '../../contexts/useToast';
import { extractErrorMessage } from './adminUtils';
import styles from './admin.module.scss';

const AUDIT_PAGE_SIZE = 25;
const AUDIT_ACTION_PRESETS = [
    'setup.init',
    'auth.login',
    'auth.login_failed',
    'auth.passkey_register',
    'auth.passkey_login',
    'auth.passkey_delete',
    'auth.oidc_login',
    'auth.forward_login',
    'admin.update_user',
    'admin.delete_user',
    'admin.update_settings',
    'admin.rotate_kek',
    'admin.set_pq_key',
    'file.upload',
    'file.delete',
    'share.create',
    'share.zk_create',
];

interface AdminAuditTabProps {
    onCopy: (text: string, label: string) => Promise<void>;
}

export default function AdminAuditTab({ onCopy }: AdminAuditTabProps) {
    const { addToast } = useToast();

    const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
    const [auditTotal, setAuditTotal] = useState(0);
    const [auditOffset, setAuditOffset] = useState(0);
    const [auditActionFilter, setAuditActionFilter] = useState('');
    const [auditLoading, setAuditLoading] = useState(false);
    const [auditError, setAuditError] = useState<string | null>(null);
    const [verifyingChain, setVerifyingChain] = useState(false);
    const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);

    const auditEpochRef = useRef(0);
    const auditAbortRef = useRef<AbortController | null>(null);

    const loadAuditLogs = useCallback(
        async (offset = auditOffset, action = auditActionFilter) => {
            auditAbortRef.current?.abort();
            const controller = new AbortController();
            auditAbortRef.current = controller;
            const epoch = ++auditEpochRef.current;

            try {
                setAuditLoading(true);
                setAuditError(null);
                const res = await adminService.getAuditLogs(
                    {
                        action: action || undefined,
                        limit: AUDIT_PAGE_SIZE,
                        offset,
                    },
                    controller.signal
                );
                if (auditEpochRef.current !== epoch || controller.signal.aborted) {
                    return;
                }
                setAuditEntries(res.entries);
                setAuditTotal(res.total);
            } catch (err: unknown) {
                if (
                    auditEpochRef.current !== epoch ||
                    controller.signal.aborted ||
                    fileService.isAbortError(err)
                ) {
                    return;
                }
                console.error('Failed to load audit logs:', err);
                setAuditError(extractErrorMessage(err, 'Failed to load audit log'));
            } finally {
                if (auditEpochRef.current === epoch && !controller.signal.aborted) {
                    setAuditLoading(false);
                }
            }
        },
        [auditOffset, auditActionFilter]
    );

    useEffect(() => {
        void loadAuditLogs(auditOffset, auditActionFilter);
    }, [auditOffset, auditActionFilter, loadAuditLogs]);

    useEffect(() => {
        return () => {
            auditEpochRef.current += 1;
            auditAbortRef.current?.abort();
            auditAbortRef.current = null;
        };
    }, []);

    const handleVerifyAuditChain = async () => {
        try {
            setVerifyingChain(true);
            const result = await adminService.verifyAuditChain();
            setAuditVerify(result);
            if (result.valid) {
                addToast(`Audit hash chain intact (${result.verified_count} entries verified)`, 'success');
            } else {
                addToast('Audit hash chain verification detected tampering!', 'error');
            }
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to verify audit hash chain'), 'error');
        } finally {
            setVerifyingChain(false);
        }
    };

    const auditActionOptions = useMemo(() => {
        const set = new Set<string>(AUDIT_ACTION_PRESETS);
        for (const entry of auditEntries) {
            if (entry.action) set.add(entry.action);
        }
        return Array.from(set).sort();
    }, [auditEntries]);

    const auditStart = auditTotal === 0 ? 0 : auditOffset + 1;
    const auditEnd = Math.min(auditOffset + auditEntries.length, auditTotal);
    const hasPrevAuditPage = auditOffset > 0;
    const hasNextAuditPage = auditOffset + AUDIT_PAGE_SIZE < auditTotal;

    return (
        <div className={styles.stack}>
            <section className={styles.card}>
                <div className={styles.cardHeader}>
                    <div>
                        <div className={styles.titleInline}>
                            <h2>Audit Log</h2>
                            <span className={styles.countTag}>{auditTotal}</span>
                        </div>
                        <p>
                            Append-only HMAC-SHA256 hash-chained log of authentication, file, and administrative events.
                        </p>
                    </div>

                    <div className={styles.auditControls}>
                        <select
                            className={styles.auditFilterSelect}
                            value={auditActionFilter}
                            aria-label="Filter by audit action"
                            onChange={(e) => {
                                setAuditActionFilter(e.target.value);
                                setAuditOffset(0);
                            }}
                        >
                            <option value="">All actions</option>
                            {auditActionOptions.map((act) => (
                                <option key={act} value={act}>
                                    {act}
                                </option>
                            ))}
                        </select>

                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => void loadAuditLogs(auditOffset, auditActionFilter)}
                            disabled={auditLoading}
                        >
                            {auditLoading ? 'Loading...' : 'Refresh'}
                        </button>

                        <button
                            type="button"
                            className={styles.primaryBtn}
                            onClick={() => void handleVerifyAuditChain()}
                            disabled={verifyingChain}
                        >
                            {verifyingChain ? 'Verifying...' : 'Verify hash chain'}
                        </button>
                    </div>
                </div>

                {auditVerify && (
                    <div
                        className={
                            auditVerify.valid
                                ? styles.auditVerifyValid
                                : styles.auditVerifyInvalid
                        }
                        role={auditVerify.valid ? 'status' : 'alert'}
                    >
                        <div className={styles.auditVerifyLeft}>
                            <span
                                className={`${styles.dot} ${auditVerify.valid ? styles.dotSuccess : styles.dotError}`}
                                aria-hidden="true"
                            />
                            {auditVerify.valid ? (
                                <span>
                                    Hash chain intact · {auditVerify.verified_count}{' '}
                                    {auditVerify.verified_count === 1 ? 'entry' : 'entries'} verified
                                </span>
                            ) : (
                                <span>
                                    Hash chain tamper warning
                                    {auditVerify.broken_at_id ? ` at entry #${auditVerify.broken_at_id}` : ''}
                                    {auditVerify.reason || auditVerify.error
                                        ? ` — ${auditVerify.reason || auditVerify.error}`
                                        : ''}
                                </span>
                            )}
                        </div>
                        {auditVerify.valid && auditVerify.head_hash && (
                            <code className={styles.auditHeadHash} title={auditVerify.head_hash}>
                                Head: {auditVerify.head_hash.slice(0, 16)}…
                            </code>
                        )}
                    </div>
                )}

                {auditError ? (
                    <div className={styles.errorBanner} role="alert">
                        <span>{auditError}</span>
                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => void loadAuditLogs(auditOffset, auditActionFilter)}
                        >
                            Retry
                        </button>
                    </div>
                ) : (
                    <div className={styles.tableWrapper}>
                        <table className={styles.compactTable}>
                            <thead>
                                <tr>
                                    <th>Timestamp</th>
                                    <th>Actor</th>
                                    <th>Action</th>
                                    <th>Target</th>
                                    <th>IP Address</th>
                                    <th className={styles.alignRight}>Entry Hash</th>
                                </tr>
                            </thead>
                            <tbody>
                                {auditLoading && auditEntries.length === 0 ? (
                                    <tr>
                                        <td colSpan={6} className={styles.emptyTable}>
                                            Loading audit entries...
                                        </td>
                                    </tr>
                                ) : auditEntries.length === 0 ? (
                                    <tr>
                                        <td colSpan={6} className={styles.emptyTable}>
                                            No audit events recorded
                                            {auditActionFilter ? ` for "${auditActionFilter}"` : ''}.
                                        </td>
                                    </tr>
                                ) : (
                                    auditEntries.map((entry) => (
                                        <tr key={entry.id}>
                                            <td className={styles.tabularCell}>
                                                {new Date(entry.created_at).toLocaleString()}
                                            </td>
                                            <td>
                                                <span className={styles.userName}>
                                                    {entry.actor_username ||
                                                        (entry.actor_id ? `user #${entry.actor_id}` : 'system')}
                                                </span>
                                            </td>
                                            <td>
                                                <code className={styles.monoTag}>{entry.action}</code>
                                            </td>
                                            <td>
                                                <div
                                                    className={styles.auditTargetCell}
                                                    title={entry.target || ''}
                                                >
                                                    {entry.target || '—'}
                                                </div>
                                            </td>
                                            <td className={styles.tabularCell}>
                                                <code className={styles.monoInline}>
                                                    {entry.ip_address || '—'}
                                                </code>
                                            </td>
                                            <td className={styles.alignRight}>
                                                <button
                                                    type="button"
                                                    className={styles.hashCopyBtn}
                                                    title={`Click to copy full hash: ${entry.entry_hash}`}
                                                    onClick={() =>
                                                        void onCopy(entry.entry_hash, 'Entry hash')
                                                    }
                                                >
                                                    {entry.entry_hash.slice(0, 14)}…
                                                </button>
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                )}

                <div className={styles.paginationBar}>
                    <span className={styles.paginationInfo}>
                        {auditTotal === 0
                            ? '0 entries'
                            : `Showing ${auditStart}–${auditEnd} of ${auditTotal} entries`}
                    </span>
                    <div className={styles.inlineActions}>
                        <button
                            type="button"
                            className={styles.smallSecondaryBtn}
                            disabled={!hasPrevAuditPage || auditLoading}
                            onClick={() =>
                                setAuditOffset((prev) => Math.max(0, prev - AUDIT_PAGE_SIZE))
                            }
                        >
                            Previous
                        </button>
                        <button
                            type="button"
                            className={styles.smallSecondaryBtn}
                            disabled={!hasNextAuditPage || auditLoading}
                            onClick={() => setAuditOffset((prev) => prev + AUDIT_PAGE_SIZE)}
                        >
                            Next
                        </button>
                    </div>
                </div>
            </section>
        </div>
    );
}
