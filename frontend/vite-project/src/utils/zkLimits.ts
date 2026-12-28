export const MAX_ZK_SHARE_PLAINTEXT_BYTES = 100 * 1024 * 1024; // 100 MiB plaintext limit
export const ZK_V2_CHUNK_SIZE = 64 * 1024;
export const ZK_V2_HEADER_BYTES = 128;
export const ZK_V2_TAG_BYTES = 16;
export const ZK_V2_EXT_HEADROOM_BYTES = 64 * 1024;

export function zkEncryptedSizeUpperBound(plaintextBytes: number): number {
    const cleanSize = Math.max(0, Math.floor(plaintextBytes));
    const chunkCount = cleanSize === 0 ? 1 : Math.ceil(cleanSize / ZK_V2_CHUNK_SIZE);
    return (
        cleanSize +
        ZK_V2_HEADER_BYTES +
        chunkCount * ZK_V2_TAG_BYTES +
        ZK_V2_EXT_HEADROOM_BYTES
    );
}

// 100 MiB plaintext + 1600*16 chunk tags + 128B header + 64 KiB extension headroom = 104,948,864 bytes.
export const MAX_ZK_BROWSER_CIPHERTEXT_BYTES = zkEncryptedSizeUpperBound(
    MAX_ZK_SHARE_PLAINTEXT_BYTES
);

export function shellSingleQuote(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildZkCliDecryptCommand(
    filename: string,
    key: string,
    objectKey?: string
): string {
    const safeName = (filename || 'decrypted-file').trim() || 'decrypted-file';
    const keyArg = key ? shellSingleQuote(key) : "'<key-from-url-fragment>'";
    const cleanObjKey = (objectKey || '').trim();
    const objKeyArg = cleanObjKey ? shellSingleQuote(cleanObjKey) : "'<object-key>'";
    return `0x40 decrypt --zk-key ${keyArg} --object-key ${objKeyArg} ${shellSingleQuote(`${safeName}.0x40`)} ${shellSingleQuote(safeName)}`;
}
