//go:build !linux

package agent

func rootUsage() (uint64, uint64) { return 0, 0 }
