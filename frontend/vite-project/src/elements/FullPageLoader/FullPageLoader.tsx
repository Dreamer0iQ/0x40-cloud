import DataPulseLoader from '../Logo/DataPulseLoader'
import styles from './FullPageLoader.module.scss'

export default function FullPageLoader() {
    return (
        <div
            className={styles.fullPageLoader}
            role="status"
            aria-live="polite"
            aria-label="Loading"
        >
            <DataPulseLoader width={80} height={80} />
            <span className="srOnly">Loading...</span>
        </div>
    )
}
