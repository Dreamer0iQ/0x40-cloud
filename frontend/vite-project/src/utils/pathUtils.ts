export const sanitizePath = (path: string): string => {
    if (!path) return '/';
    
    return path
        .replace(/\.\./g, '')  // Убираем ../
        .replace(/\\/g, '/')   // Заменяем \ на /
        .replace(/\/+/g, '/')  // Убираем множественные /
        .replace(/^\/+/, '/')  // Оставляем только один / в начале
        .replace(/\/+$/, '')   // Убираем / в конце
        .trim();
};

export const MAX_PATH_LENGTH = 1024;

export const isValidPath = (path: string): boolean => {
    if (!path) return true;
    if (path.length > MAX_PATH_LENGTH) return false;

    if (path.includes('..') || path.includes('\\')) {
        return false;
    }

    for (let i = 0; i < path.length; i++) {
        const code = path.charCodeAt(i);
        if (code <= 0x1f || code === 0x7f) {
            return false;
        }
    }

    return true;
};

export const normalizePath = (path: string): string => {
    if (!path || path === '/') return '/';
    
    const sanitized = sanitizePath(path);
    
    if (!isValidPath(sanitized)) {
        console.warn('Invalid path detected, returning root:', path);
        return '/';
    }
    
    // Убираем пустые части
    const parts = sanitized.split('/').filter(Boolean);
    
    // Ограничиваем глубину (максимум 10 уровней)
    const maxDepth = 10;
    if (parts.length > maxDepth) {
        console.warn('Path too deep, truncating:', path);
        return '/' + parts.slice(0, maxDepth).join('/') + '/';
    }
    
    // Backend expects paths to end with / (except root which is already /)
    return parts.length > 0 ? '/' + parts.join('/') + '/' : '/';
};

export const getPathParts = (path: string): Array<{ name: string; path: string }> => {
    const normalizedPath = normalizePath(path);
    
    if (normalizedPath === '/') {
        return [{ name: 'Home', path: '/' }];
    }
    
    const parts = normalizedPath.split('/').filter(Boolean);
    const result = [{ name: 'Home', path: '/' }];
    
    let currentPath = '';
    for (const part of parts) {
        currentPath += '/' + part;
        result.push({
            name: part,
            path: currentPath + '/' 
        });
    }
    
    return result;
};

export const joinPath = (...parts: string[]): string => {
    const joined = parts.join('/');
    return normalizePath(joined);
};

export const getParentPath = (path: string): string => {
    const normalized = normalizePath(path);
    
    if (normalized === '/') return '/';
    
    const parts = normalized.split('/').filter(Boolean);
    parts.pop();
    
    return parts.length > 0 ? '/' + parts.join('/') + '/' : '/';
};

interface LocationLike {
    pathname?: string;
    search?: string;
    hash?: string;
}

/**
 * Resolves a safe same-origin post-login redirect path from router location state,
 * blocking open redirects (protocol-relative, full URLs, backslashes, control chars)
 * and login/setup redirect loops.
 */
export const resolveSafePostLoginPath = (from: unknown, fallback = '/dashboard'): string => {
    let candidate = '';
    if (typeof from === 'string') {
        candidate = from;
    } else if (from && typeof from === 'object') {
        const loc = from as LocationLike;
        if (typeof loc.pathname === 'string') {
            candidate = `${loc.pathname}${typeof loc.search === 'string' ? loc.search : ''}${typeof loc.hash === 'string' ? loc.hash : ''}`;
        }
    }

    const trimmed = candidate.trim();
    if (
        !trimmed ||
        !trimmed.startsWith('/') ||
        trimmed.startsWith('//') ||
        trimmed.startsWith('/\\') ||
        /[\r\n\t]/.test(trimmed)
    ) {
        return fallback;
    }

    const pathname = trimmed.split(/[?#]/)[0];
    if (pathname === '/login' || pathname === '/register' || pathname === '/setup') {
        return fallback;
    }

    return trimmed;
};
