//go:build unix

package tlscert

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func runningAsRoot() bool { return os.Geteuid() == 0 }

func fileOwner(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}

func fileGroup(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, false
	}
	return int(stat.Gid), true
}

func lookupUID(name string) (int, bool) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(account.Uid)
	return uid, err == nil
}

func lookupGID(name string) (int, bool) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(account.Gid)
	return gid, err == nil
}

func chown(path string, uid, gid int) error { return os.Chown(path, uid, gid) }
