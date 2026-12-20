//go:build !unix

package kmods

import "os"

func trustedAutoloadFileInfo(info os.FileInfo) bool {
	return info.Mode().Perm()&0o022 == 0
}

func autoloadLinkCount(os.FileInfo) uint64 {
	return 1
}
