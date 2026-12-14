//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const maxValidPOSIXID = 2147483647

func parseHostOwnerID(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "0") {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > maxValidPOSIXID {
		return 0, false
	}
	return v, true
}

// resolveTargetOwner determines the desired non-root (uid, gid) ownership for targetPath
// so that running the Management TUI container as root never hijacks a host user's .env
// (or .env.bak.*) file to root:root.
//
// Precedence:
//  1. Existing regular file's non-root uid/gid (via os.Lstat).
//  2. Valid non-root HOST_UID / HOST_GID environment variables passed by the 0x40-cloud wrapper.
//  3. Parent directory's non-root uid/gid (useful when creating .env or .env.bak.<ts> for the first time).
func resolveTargetOwner(targetPath string, getenv func(string) string) (uid int, gid int, ok bool) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if info, err := os.Lstat(targetPath); err == nil {
		if st, stOK := info.Sys().(*syscall.Stat_t); stOK {
			if st.Uid != 0 || st.Gid != 0 {
				return int(st.Uid), int(st.Gid), true
			}
		}
	}

	hostUID, uidOK := parseHostOwnerID(getenv("HOST_UID"))
	hostGID, gidOK := parseHostOwnerID(getenv("HOST_GID"))
	if uidOK && gidOK {
		return hostUID, hostGID, true
	}

	if dirInfo, err := os.Stat(filepath.Dir(targetPath)); err == nil {
		if st, stOK := dirInfo.Sys().(*syscall.Stat_t); stOK {
			if st.Uid != 0 || st.Gid != 0 {
				return int(st.Uid), int(st.Gid), true
			}
		}
	}

	return 0, 0, false
}

func preserveOwnerOnTempFile(tmp *os.File, targetPath string) {
	if tmp == nil || os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := resolveTargetOwner(targetPath, os.Getenv)
	if !ok {
		return
	}
	if err := tmp.Chown(uid, gid); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not preserve %d:%d ownership on %s: %v\n", uid, gid, targetPath, err)
	}
}
