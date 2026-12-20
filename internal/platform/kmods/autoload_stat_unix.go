//go:build unix && !linux

package kmods

import (
	"os"
	"syscall"
)

func trustedAutoloadFileInfo(info os.FileInfo) bool {
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 || st.Uid == uint32(os.Geteuid())
}

func autoloadLinkCount(info os.FileInfo) uint64 {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return uint64(st.Nlink)
}
