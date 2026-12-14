import { useEffect, useState } from 'react';
import { fileService } from '../../services/fileService';
import styles from './trash.module.scss';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import FileList from '../../elements/fileList/fileList';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';

export default function Trash() {
    const [emptying, setEmptying] = useState(false);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const { addToast } = useToast();
    const confirm = useConfirm();

    useEffect(() => {
        return () => {
            document.body.style.overflow = 'unset';
        };
    }, []);

    const handleEmptyTrash = async () => {
        const confirmed = await confirm({
            title: 'Empty Trash',
            message: 'Permanently delete ALL files in Trash? This action cannot be undone.',
            confirmLabel: 'Empty Trash',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setEmptying(true);
            await fileService.emptyTrash();
            addToast('Trash emptied', 'success');
            setRefreshTrigger(prev => prev + 1);
        } catch (error) {
            console.error('Failed to empty trash:', error);
            addToast('Failed to empty trash', 'error');
        } finally {
            setEmptying(false);
        }
    };

    return (
        <div className={styles.storageWrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <div className={styles.headerRow}>
                        <h2>Trash</h2>
                        <button
                            type="button"
                            className={styles.emptyTrashBtn}
                            onClick={() => void handleEmptyTrash()}
                            disabled={emptying}
                        >
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="3 6 5 6 21 6" />
                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                            </svg>
                            <span>{emptying ? 'Emptying...' : 'Empty Trash'}</span>
                        </button>
                    </div>
                    <FileList
                        refreshTrigger={refreshTrigger}
                        mode="trash"
                    />
                </div>
            </ToolBar>
        </div>
    );
}
