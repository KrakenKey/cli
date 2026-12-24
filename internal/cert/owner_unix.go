//go:build !windows

package cert

import (
	"os"
	"syscall"
)

// copyOwner gives f the owner and group of the file info describes, so that
// replacing a file keeps, for example, the group a web server reads it with.
func copyOwner(f *os.File, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if own, err := f.Stat(); err == nil {
		if cur, ok := own.Sys().(*syscall.Stat_t); ok && cur.Uid == st.Uid && cur.Gid == st.Gid {
			return nil
		}
	}
	return f.Chown(int(st.Uid), int(st.Gid))
}
