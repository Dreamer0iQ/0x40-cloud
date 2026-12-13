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
