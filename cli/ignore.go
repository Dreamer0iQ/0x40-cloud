package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	IgnoreFilename     = ".0x40ignore"
	maxIgnoreFileBytes = 1 << 20 // 1 MiB safety cap for .0x40ignore
)

type ignoreRule struct {
	pattern  string
	negate   bool
	dirOnly  bool
	anchored bool
}

// IgnoreMatcher evaluates gitignore-style rules loaded from .0x40ignore along
// with built-in always-ignored metadata files.
type IgnoreMatcher struct {
	rules []ignoreRule
}

// DefaultIgnoreMatcher returns an IgnoreMatcher with only built-in ignore rules.
func DefaultIgnoreMatcher() *IgnoreMatcher {
	return &IgnoreMatcher{}
}

// LoadIgnoreFile loads <dir>/.0x40ignore if it exists. If the file does not
// exist, it returns a matcher containing only the built-in ignore rules.
func LoadIgnoreFile(dir string) (*IgnoreMatcher, error) {
	ignorePath := filepath.Join(dir, IgnoreFilename)
	f, err := os.Open(ignorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultIgnoreMatcher(), nil
		}
		return nil, err
	}
	defer f.Close()
	return parseIgnoreBounded(f)
}

// LoadIgnoreFileFromRoot loads .0x40ignore strictly within root (preventing symlink escapes).
func LoadIgnoreFileFromRoot(root *os.Root) (*IgnoreMatcher, error) {
	if root == nil {
		return DefaultIgnoreMatcher(), nil
	}
	f, err := root.Open(IgnoreFilename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultIgnoreMatcher(), nil
		}
		return nil, err
	}
	defer f.Close()
	return parseIgnoreBounded(f)
}

func parseIgnoreBounded(r io.Reader) (*IgnoreMatcher, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxIgnoreFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxIgnoreFileBytes {
		return nil, fmt.Errorf("%s exceeds safety limit of %d bytes", IgnoreFilename, maxIgnoreFileBytes)
	}
	return ParseIgnore(bytes.NewReader(data))
}

// ParseIgnore parses gitignore-style rules from r.
func ParseIgnore(r io.Reader) (*IgnoreMatcher, error) {
	m := &IgnoreMatcher{}
	if r == nil {
		return m, nil
	}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if rule, ok := parseIgnoreLine(scanner.Text()); ok {
			m.rules = append(m.rules, rule)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return m, nil
}

func parseIgnoreLine(raw string) (ignoreRule, bool) {
	line := strings.TrimSuffix(raw, "\r")
	line = trimTrailingUnescapedSpaces(line)
	if strings.TrimSpace(line) == "" {
		return ignoreRule{}, false
	}
	if strings.HasPrefix(line, "#") {
		return ignoreRule{}, false
	}

	var rule ignoreRule
	if strings.HasPrefix(line, "!") {
		rule.negate = true
		line = line[1:]
	} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
		line = line[1:]
	}

	if line == "" {
		return ignoreRule{}, false
	}

	if strings.HasSuffix(line, "/") {
		rule.dirOnly = true
		line = strings.TrimRight(line, "/")
	}
	if line == "" {
		return ignoreRule{}, false
	}

	if strings.HasPrefix(line, "/") {
		rule.anchored = true
		line = strings.TrimLeft(line, "/")
	} else if strings.Contains(line, "/") {
		rule.anchored = true
	}

	if line == "" {
		return ignoreRule{}, false
	}

	rule.pattern = line
	return rule, true
}

func trimTrailingUnescapedSpaces(s string) string {
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		if len(s) >= 2 && s[len(s)-2] == '\\' {
			// Unescape trailing "\ " -> " "
			s = s[:len(s)-2] + s[len(s)-1:]
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

func isBuiltinIgnoredName(base string) bool {
	switch base {
	case BisyncStateFilename, BisyncLockFilename, StatCacheFilename, IgnoreFilename, ".DS_Store":
		return true
	}
	if strings.HasPrefix(base, ".0x40-bisync-state-") && strings.HasSuffix(base, ".tmp") {
		return true
	}
	if strings.HasPrefix(base, ".0x40-statcache-") && strings.HasSuffix(base, ".tmp") {
		return true
	}
	if strings.HasPrefix(base, ".0x40-dl-") && strings.HasSuffix(base, ".tmp") {
		return true
	}
	return false
}

// Match reports whether relPath (slash-separated relative to sync root) should
// be ignored. Built-in metadata files are always ignored and cannot be negated.
// If any ancestor directory of relPath is ignored, relPath is also ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	clean := normalizeIgnoreRelPath(relPath)
	if clean == "" {
		return false
	}

	parts := strings.Split(clean, "/")
	for _, seg := range parts {
		if isBuiltinIgnoredName(seg) {
			return true
		}
	}

	if m == nil || len(m.rules) == 0 {
		return false
	}

	// If any ancestor directory is ignored, everything beneath it is ignored.
	for i := 1; i < len(parts); i++ {
		ancestor := strings.Join(parts[:i], "/")
		if m.matchExact(ancestor, true) {
			return true
		}
	}

	return m.matchExact(clean, isDir)
}

func (m *IgnoreMatcher) matchExact(relPath string, isDir bool) bool {
	base := path.Base(relPath)
	ignored := false
	for _, rule := range m.rules {
		if rule.dirOnly && !isDir {
			continue
		}
		if ruleMatchesPath(rule, relPath, base) {
			ignored = !rule.negate
		}
	}
	return ignored
}

func normalizeIgnoreRelPath(relPath string) string {
	s := filepath.ToSlash(strings.TrimSpace(relPath))
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.Trim(s, "/")
	if s == "." {
		return ""
	}
	return s
}

func ruleMatchesPath(rule ignoreRule, relPath, base string) bool {
	if rule.anchored {
		return matchGlobPath(rule.pattern, relPath)
	}
	if matchGlobSegment(rule.pattern, base) {
		return true
	}
	return matchGlobPath(rule.pattern, relPath)
}

// matchGlobPath matches a slash-separated pattern (supporting ** across directory
// boundaries as well as *, ?, and [...] character classes) against a slash-separated
// relative path using O(P*S) dynamic programming.
func matchGlobPath(pattern, target string) bool {
	patSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(target, "/")

	pLen := len(patSegs)
	tLen := len(pathSegs)

	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, tLen+1)
	}
	dp[0][0] = true

	for i := 1; i <= pLen; i++ {
		if patSegs[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
			for j := 1; j <= tLen; j++ {
				// ** matches 0 segments (dp[i-1][j]) or 1+ segments (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			}
			continue
		}
		for j := 1; j <= tLen; j++ {
			if dp[i-1][j-1] && matchGlobSegment(patSegs[i-1], pathSegs[j-1]) {
				dp[i][j] = true
			}
		}
	}

	return dp[pLen][tLen]
}

func matchGlobSegment(pat, seg string) bool {
	if pat == "**" || pat == "*" {
		return true
	}
	// Collapse any inline "**" to "*" and convert gitignore "[!x]" to Go path.Match "[^x]".
	norm := strings.ReplaceAll(pat, "**", "*")
	norm = convertNegatedCharClasses(norm)
	ok, err := path.Match(norm, seg)
	if err != nil {
		return pat == seg
	}
	return ok
}

func convertNegatedCharClasses(pat string) string {
	if !strings.Contains(pat, "[!") {
		return pat
	}
	var b strings.Builder
	b.Grow(len(pat))
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\\' && i+1 < len(pat) {
			b.WriteByte(pat[i])
			b.WriteByte(pat[i+1])
			i++
			continue
		}
		if pat[i] == '[' && i+1 < len(pat) && pat[i+1] == '!' {
			b.WriteString("[^")
			i++
			continue
		}
		b.WriteByte(pat[i])
	}
	return b.String()
}
