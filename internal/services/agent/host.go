package agent

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type hostSampler struct {
	mu          sync.Mutex
	total, idle uint64
	latest      *protocol.HostMetrics
	sampled     time.Time
	storageAt   time.Time
}

func (h *hostSampler) cpu(stat string) *float64 {
	fields := strings.Fields(strings.SplitN(stat, "\n", 2)[0])
	if len(fields) < 5 || fields[0] != "cpu" {
		return nil
	}
	var total, idle uint64
	// Guest times already appear in user and nice.
	for i, v := range fields[1:min(len(fields), 9)] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil
		}
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	last, prevIdle := h.total, h.idle
	h.total, h.idle = total, idle
	if last == 0 || total <= last || idle < prevIdle || idle-prevIdle > total-last {
		return nil
	}
	pct := 100 * float64(total-last-(idle-prevIdle)) / float64(total-last)
	return &pct
}

func hostFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (h *hostSampler) sample(maxAge time.Duration) *protocol.HostMetrics {
	if runtime.GOOS != "linux" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Older panels still read the heartbeat. Reuse the most recent fast
	// sample so concurrent reports do not advance the CPU baseline twice.
	if h.latest != nil && time.Since(h.sampled) < maxAge {
		return h.latest
	}
	m := &protocol.HostMetrics{Cores: runtime.NumCPU(), CPUPercent: h.cpu(hostFile("/proc/stat"))}
	m.Load1, m.Uptime = loadAvg1(), uptimeSeconds()
	m.MemUsed, m.MemTotal = memInfo()
	if h.latest != nil && time.Since(h.storageAt) < 10*time.Second {
		m.DiskUsed, m.DiskTotal = h.latest.DiskUsed, h.latest.DiskTotal
		m.SwapUsed, m.SwapTotal = h.latest.SwapUsed, h.latest.SwapTotal
	} else {
		h.storageAt = time.Now()
		m.DiskUsed, m.DiskTotal = rootUsage()
		var free uint64
		for line := range strings.SplitSeq(hostFile("/proc/meminfo"), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if f[0] == "SwapTotal:" {
				m.SwapTotal, _ = strconv.ParseUint(f[1], 10, 64)
			}
			if f[0] == "SwapFree:" {
				free, _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
		m.SwapUsed = (m.SwapTotal - min(free, m.SwapTotal)) * 1024
		m.SwapTotal *= 1024
	}
	for _, path := range []string{"/proc/net/sockstat", "/proc/net/sockstat6"} {
		for line := range strings.SplitSeq(hostFile(path), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[1] != "inuse" {
				continue
			}
			n, err := strconv.Atoi(f[2])
			if err != nil {
				continue
			}
			var counter **int
			switch f[0] {
			case "TCP:", "TCP6:":
				counter = &m.TCP
			case "UDP:", "UDP6:":
				counter = &m.UDP
			default:
				continue
			}
			if *counter == nil {
				*counter = new(int)
			}
			**counter += n
		}
	}
	m.BootID = strings.TrimSpace(hostFile("/proc/sys/kernel/random/boot_id"))
	m.Interfaces = networkCounters(hostFile("/proc/net/dev"), func(name string) bool {
		_, err := os.Stat("/sys/class/net/" + name + "/device")
		return err == nil
	})
	h.latest, h.sampled = m, time.Now()
	return m
}

// Prefer hardware-backed interfaces (including virtual NICs presented by a
// hypervisor). Containers often expose only a virtual Ethernet interface.
func networkCounters(dev string, hardware func(string) bool) map[string]protocol.InterfaceBytes {
	physical := map[string]protocol.InterfaceBytes{}
	fallback := map[string]protocol.InterfaceBytes{}
	for line := range strings.SplitSeq(dev, "\n") {
		name, raw, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "lo" || name == "" {
			continue
		}
		fields := strings.Fields(raw)
		if len(fields) < 9 {
			continue
		}
		rx, e1 := strconv.ParseUint(fields[0], 10, 64)
		tx, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		counter := protocol.InterfaceBytes{Upload: tx, Download: rx}
		if hardware(name) {
			physical[name] = counter
		} else if (strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en")) && !strings.Contains(name, ".") {
			fallback[name] = counter
		}
	}
	if len(physical) > 0 {
		return physical
	}
	return fallback
}
