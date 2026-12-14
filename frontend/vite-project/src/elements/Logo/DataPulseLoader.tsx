import styles from './DataPulseLoader.module.scss';

interface DataPulseLoaderProps {
    width?: number;
    height?: number;
}

export default function DataPulseLoader({ width = 64, height = 64 }: DataPulseLoaderProps) {
    return (
        <svg
            width={width}
            height={height}
            viewBox="0 0 64 64"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-hidden="true"
        >
            <rect x="4" y="4" width="56" height="56" rx="14" fill="#0061FF" />
            <path
                className={styles.animPulse1}
                d="M32 14L48 23.2V41.6L32 50.8L16 41.6V23.2L32 14Z"
                fill="#FFFFFF"
                fillOpacity="0.16"
            />
            <path
                className={styles.animPulse2}
                d="M32 14L48 23.2L32 32.4L16 23.2L32 14Z"
                fill="#FFFFFF"
            />
            <path
                className={styles.animPulse3}
                d="M16 23.2L32 32.4V50.8L16 41.6V23.2Z"
                fill="#FFFFFF"
                fillOpacity="0.72"
            />
            <path
                className={styles.animPulse4}
                d="M48 23.2L32 32.4V50.8L48 41.6V23.2Z"
                fill="#FFFFFF"
                fillOpacity="0.42"
            />
        </svg>
    );
}
