//go:build !unix

package main

import "os"

func resolveTargetOwner(_ string, _ func(string) string) (uid int, gid int, ok bool) {
	return 0, 0, false
}

func preserveOwnerOnTempFile(_ *os.File, _ string) {}

func statOwnerUID(_ os.FileInfo) (int, bool) {
	return 0, false
}
