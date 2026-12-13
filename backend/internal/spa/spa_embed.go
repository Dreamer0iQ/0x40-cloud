//go:build embedspa

package spa

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distEmbed embed.FS

func embeddedDistFS() fs.FS {
	sub, err := fs.Sub(distEmbed, "dist")
	if err != nil {
		return nil
	}
	return sub
}
