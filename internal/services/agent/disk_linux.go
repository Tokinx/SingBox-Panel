package agent

import "syscall"

func rootUsage() (used, total uint64) {
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil || stat.Bsize <= 0 || stat.Bfree > stat.Blocks {
		return 0, 0
	}
	return (stat.Blocks - stat.Bfree) * uint64(stat.Bsize), stat.Blocks * uint64(stat.Bsize)
}
