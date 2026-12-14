// @vitest-environment node
import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  MAX_PATH_LENGTH,
  getParentPath,
  getPathParts,
  isValidPath,
  joinPath,
  normalizePath,
  resolveSafePostLoginPath,
  sanitizePath,
} from '../pathUtils';

describe('pathUtils', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('isValidPath', () => {
    it('accepts root, empty, and standard ASCII paths', () => {
      expect(isValidPath('')).toBe(true);
      expect(isValidPath('/')).toBe(true);
      expect(isValidPath('/projects/2026/design-specs/')).toBe(true);
    });

    it('accepts Unicode, Cyrillic, CJK, and emoji paths', () => {
      expect(isValidPath('/Документы/Отчёт 2026/')).toBe(true);
      expect(isValidPath('/日本語/写真/旅行/')).toBe(true);
      expect(isValidPath('/中文/备份资料/')).toBe(true);
      expect(isValidPath('/한국어/프로젝트/')).toBe(true);
      expect(isValidPath('/Café/naïve/🚀/')).toBe(true);
    });

    it('rejects path traversal and backslashes', () => {
      expect(isValidPath('..')).toBe(false);
      expect(isValidPath('../etc/passwd')).toBe(false);
      expect(isValidPath('/docs/../secret/')).toBe(false);
      expect(isValidPath('foo/bar/..')).toBe(false);
      expect(isValidPath('\\windows\\system32')).toBe(false);
      expect(isValidPath('/safe\\unsafe')).toBe(false);
    });

    it('rejects ASCII control characters and DEL', () => {
      expect(isValidPath('/hello\x00world')).toBe(false);
      expect(isValidPath('/line1\nline2')).toBe(false);
      expect(isValidPath('/line1\rline2')).toBe(false);
      expect(isValidPath('/tab\tchar')).toBe(false);
      expect(isValidPath('/unit\x1fsep')).toBe(false);
      expect(isValidPath('/del\x7fchar')).toBe(false);
    });

    it('enforces MAX_PATH_LENGTH boundary', () => {
      expect(isValidPath('a'.repeat(MAX_PATH_LENGTH))).toBe(true);
      expect(isValidPath('a'.repeat(MAX_PATH_LENGTH + 1))).toBe(false);
    });
  });

  describe('sanitizePath & normalizePath', () => {
    it('sanitizes traversal segments, backslashes, and repeated slashes', () => {
      expect(sanitizePath('')).toBe('/');
      expect(sanitizePath('///a\\\\b//../c///')).toBe('/a/b/c');
    });

    it('normalizes valid paths with leading and trailing slash', () => {
      expect(normalizePath('')).toBe('/');
      expect(normalizePath('/')).toBe('/');
      expect(normalizePath('docs/2026')).toBe('/docs/2026/');
      expect(normalizePath('/Документы/Отчёт/')).toBe('/Документы/Отчёт/');
      expect(normalizePath('/日本語/資料')).toBe('/日本語/資料/');
    });

    it('returns root when control characters make sanitized path invalid', () => {
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      expect(normalizePath('/bad\x00path')).toBe('/');
      expect(warnSpy).toHaveBeenCalled();
    });

    it('truncates paths deeper than 10 levels', () => {
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const deep = '/1/2/3/4/5/6/7/8/9/10/11/12';
      expect(normalizePath(deep)).toBe('/1/2/3/4/5/6/7/8/9/10/');
      expect(warnSpy).toHaveBeenCalled();
    });
  });

  describe('getPathParts, joinPath & getParentPath', () => {
    it('builds breadcrumb parts cleanly', () => {
      expect(getPathParts('/')).toEqual([{ name: 'Home', path: '/' }]);
      expect(getPathParts('/Документы/Архив/')).toEqual([
        { name: 'Home', path: '/' },
        { name: 'Документы', path: '/Документы/' },
        { name: 'Архив', path: '/Документы/Архив/' },
      ]);
    });

    it('joins and computes parent paths accurately', () => {
      expect(joinPath('/', 'docs', 'notes')).toBe('/docs/notes/');
      expect(getParentPath('/')).toBe('/');
      expect(getParentPath('/docs/')).toBe('/');
      expect(getParentPath('/docs/notes/')).toBe('/docs/');
    });
  });

  describe('resolveSafePostLoginPath', () => {
    it('preserves safe same-origin deep links with query and hash', () => {
      expect(
        resolveSafePostLoginPath({
          pathname: '/storage',
          search: '?path=%2FWork%2F',
          hash: '#top',
        })
      ).toBe('/storage?path=%2FWork%2F#top');
      expect(resolveSafePostLoginPath('/settings')).toBe('/settings');
    });

    it('rejects protocol-relative, external URLs, backslashes, and login/setup loops', () => {
      expect(resolveSafePostLoginPath('//evil.example/phish')).toBe('/dashboard');
      expect(resolveSafePostLoginPath('https://evil.example/phish')).toBe('/dashboard');
      expect(resolveSafePostLoginPath('/\\evil.example')).toBe('/dashboard');
      expect(resolveSafePostLoginPath('/login')).toBe('/dashboard');
      expect(resolveSafePostLoginPath('/register')).toBe('/dashboard');
      expect(resolveSafePostLoginPath('/setup')).toBe('/dashboard');
      expect(resolveSafePostLoginPath(null)).toBe('/dashboard');
      expect(resolveSafePostLoginPath(undefined)).toBe('/dashboard');
    });
  });
});

