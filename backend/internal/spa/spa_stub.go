//go:build !embedspa

package spa

import "io/fs"

func embeddedDistFS() fs.FS {
	return nil
}
