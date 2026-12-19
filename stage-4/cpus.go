package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// cpuQuota returns the number of CPUs the container may use (its cgroup CPU quota, rounded
// up), or 0 when there is no quota. The Go runtime of this build sizes its worker threads
// by the host's CPUs; under a smaller quota those threads, the collector's included, would
// be throttled against each other.
func cpuQuota() int {
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil { // cgroup v2
		f := strings.Fields(string(raw))
		if len(f) == 2 && f[0] != "max" {
			return ceilDiv(f[0], f[1])
		}
		return 0
	}
	quota, err1 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_quota_us") // cgroup v1
	period, err2 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
	if err1 != nil || err2 != nil {
		return 0
	}
	return ceilDiv(strings.TrimSpace(string(quota)), strings.TrimSpace(string(period)))
}

func ceilDiv(a, b string) int {
	q, err1 := strconv.ParseInt(a, 10, 64)
	p, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || q <= 0 || p <= 0 {
		return 0
	}
	return int((q + p - 1) / p)
}

// fitToQuota sets the runtime's parallelism to the container's CPU quota.
func fitToQuota() {
	if n := cpuQuota(); n > 0 && n < runtime.NumCPU() {
		runtime.GOMAXPROCS(n)
	}
}
