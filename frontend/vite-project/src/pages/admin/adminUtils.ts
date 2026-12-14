export const BYTES_PER_GB = 1024 * 1024 * 1024;

export function bytesToGBString(bytes: number): string {
    if (!bytes || bytes <= 0) return '0';
    return String(Math.round((bytes / BYTES_PER_GB) * 100) / 100);
}

export function extractErrorMessage(err: unknown, fallback: string): string {
    return (
        (err as { response?: { data?: { error?: string } }; message?: string })?.response?.data?.error ||
        (err as { message?: string })?.message ||
        fallback
    );
}
