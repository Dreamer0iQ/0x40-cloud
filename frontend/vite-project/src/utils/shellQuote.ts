/**
 * Quotes an arbitrary string as a single POSIX shell argument using single
 * quotes (preventing variable expansion, command substitution, globbing, and
 * backslash interpretation).
 *
 * Strips CR (\r), LF (\n), and NUL (\0) control characters before quoting so
 * multi-line command injection into interactive terminals is impossible.
 */
export function posixShellQuote(arg: string): string {
    const sanitized = String(arg).replace(/[\r\n\0]/g, '');
    return `'${sanitized.replace(/'/g, "'\\''")}'`;
}
