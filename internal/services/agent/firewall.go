package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

const (
	defaultFirewallBackupDir       = "/var/lib/singbox-panel-agent/firewall-backups"
	defaultOSReleasePath           = "/etc/os-release"
	defaultSSHDConfigPath          = "/etc/ssh/sshd_config"
	defaultFirewallRollbackSeconds = 60
)

type firewallEnv struct {
	run              commandRunner
	runWithInput     func(ctx context.Context, stdin string, name string, args ...string) (string, error)
	lookPath         func(string) bool
	readFile         func(string) ([]byte, error)
	writeFile        func(string, []byte, os.FileMode) error
	mkdirAll         func(string, os.FileMode) error
	stat             func(string) (os.FileInfo, error)
	now              func() time.Time
	backupDir        string
	osReleasePath    string
	sshdConfigPath   string
	procNetTCPPaths  []string
	rollbackDuration time.Duration
}

func defaultFirewallEnv() firewallEnv {
	return firewallEnv{
		run:              run,
		runWithInput:     runWithStdin,
		lookPath:         commandExists,
		readFile:         os.ReadFile,
		writeFile:        writeAtomicFile,
		mkdirAll:         os.MkdirAll,
		stat:             os.Stat,
		now:              time.Now,
		backupDir:        defaultFirewallBackupDir,
		osReleasePath:    defaultOSReleasePath,
		sshdConfigPath:   defaultSSHDConfigPath,
		procNetTCPPaths:  []string{"/proc/net/tcp", "/proc/net/tcp6"},
		rollbackDuration: defaultFirewallRollbackSeconds * time.Second,
	}
}

func runWithStdin(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var buf cappedCommandOutput
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return strings.TrimSpace(buf.String()), err
}

type backendProbe struct {
	Backend                protocol.FirewallBackend
	Installed              bool
	Active                 bool
	ServicePresent         bool
	DefaultInboundPolicy   string
	Rules                  []protocol.FirewallRule
	HasIndependentBlocking bool
	NativeNFTables         bool
	NFTCompatOnly          bool
	LegacyActive           bool
	LegacyRules            []protocol.FirewallRule
	Variant                string
}

type backendBackup struct {
	Backend    protocol.FirewallBackend `json:"backend"`
	CreatedAt  int64                    `json:"created_at"`
	WasActive  bool                     `json:"was_active"`
	WasEnabled bool                     `json:"was_enabled"`
	WasNone    bool                     `json:"was_none"`
	Policy     string                   `json:"policy,omitempty"`
	Files      map[string]string        `json:"files,omitempty"`
	Text       string                   `json:"text,omitempty"`
	TextV6     string                   `json:"text_v6,omitempty"`
	Meta       string                   `json:"meta,omitempty"`
}

type firewallDriver interface {
	Name() protocol.FirewallBackend
	Installed(ctx context.Context) bool
	Probe(ctx context.Context) (backendProbe, error)
	UpsertRule(ctx context.Context, existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) error
	DeleteRule(ctx context.Context, rule protocol.FirewallRule) error
	SyncPorts(ctx context.Context, current protocol.FirewallSnapshot, ports []protocol.FirewallPortSpec) error
	SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd, sshPorts []int, runtimeOnly bool) error
	Install(ctx context.Context, cmd protocol.FirewallInstallCmd, sshPorts []int, progress func(string, string)) error
	CaptureBackup(ctx context.Context) (backendBackup, error)
	RestoreBackup(ctx context.Context, backup backendBackup) error
	Persist(ctx context.Context) error
}

type pendingFirewallTx struct {
	ID         string
	Backend    protocol.FirewallBackend
	ExpiresAt  int64
	Backup     backendBackup
	BackupPath string
	Timer      *time.Timer
}

type firewallManager struct {
	env     firewallEnv
	drivers map[protocol.FirewallBackend]firewallDriver

	mu        sync.Mutex
	pendingTx *pendingFirewallTx
	closed    bool
}

func newFirewallManager() *firewallManager {
	return newFirewallManagerWithEnv(defaultFirewallEnv())
}

func newFirewallManagerWithEnv(env firewallEnv) *firewallManager {
	if env.rollbackDuration <= 0 {
		env.rollbackDuration = defaultFirewallRollbackSeconds * time.Second
	}
	if env.now == nil {
		env.now = time.Now
	}
	if env.backupDir == "" {
		env.backupDir = defaultFirewallBackupDir
	}
	fm := &firewallManager{
		env: env,
	}
	fm.drivers = map[protocol.FirewallBackend]firewallDriver{
		protocol.FirewallBackendUFW:       &ufwDriver{env: env},
		protocol.FirewallBackendFirewalld: &firewalldDriver{env: env},
		protocol.FirewallBackendNftables:  &nftablesDriver{env: env},
		protocol.FirewallBackendIptables:  &iptablesDriver{env: env},
	}
	return fm
}

func (fm *firewallManager) close() {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	fm.closed = true
	if fm.pendingTx != nil && fm.pendingTx.Timer != nil {
		fm.pendingTx.Timer.Stop()
		fm.pendingTx.Timer = nil
	}
}

// Summary returns the firewall summary for RegisterEvt and StatusData.
func (fm *firewallManager) Summary(ctx context.Context) *protocol.FirewallSummary {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	snap, err := fm.inspectLocked(ctx)
	if err != nil {
		return &protocol.FirewallSummary{
			State:   protocol.FirewallStateNone,
			Backend: protocol.FirewallBackendNone,
		}
	}
	s := snap.Summary
	return &s
}

// Snapshot returns the full firewall summary, ruleset hash, and rules.
func (fm *firewallManager) Snapshot(ctx context.Context) (protocol.FirewallSnapshot, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return fm.inspectLocked(ctx)
}

func (fm *firewallManager) inspectLocked(ctx context.Context) (protocol.FirewallSnapshot, error) {
	sshPorts := fm.detectSSHPorts(ctx)

	probes := make(map[protocol.FirewallBackend]backendProbe, 4)
	installed := make([]protocol.FirewallBackend, 0, 4)
	for _, b := range []protocol.FirewallBackend{
		protocol.FirewallBackendUFW,
		protocol.FirewallBackendFirewalld,
		protocol.FirewallBackendNftables,
		protocol.FirewallBackendIptables,
	} {
		drv := fm.drivers[b]
		p, err := drv.Probe(ctx)
		if err != nil {
			p = backendProbe{Backend: b, Installed: drv.Installed(ctx)}
		}
		probes[b] = p
		if p.Installed {
			installed = append(installed, b)
		}
	}

	snap := protocol.FirewallSnapshot{
		Summary: protocol.FirewallSummary{
			InstalledBackends: installed,
			ProtectedSSHPorts: sshPorts,
		},
		Rules: []protocol.FirewallRule{},
	}

	if conflictBackends, reason, conflictRules := detectFirewallConflicts(probes, sshPorts); len(conflictBackends) > 0 {
		filteredConflictRules := make(map[string][]protocol.FirewallRule, len(conflictRules))
		for k, v := range conflictRules {
			filteredConflictRules[k] = filterPortRules(v)
		}
		snap.Summary.State = protocol.FirewallStateConflict
		snap.Summary.Backend = conflictBackends[0]
		snap.Summary.Active = true
		snap.Summary.CanManage = false
		snap.Summary.ConflictBackends = conflictBackends
		snap.Summary.ConflictReason = reason
		snap.ConflictRules = filteredConflictRules
		snap.Rules = append([]protocol.FirewallRule{}, filteredConflictRules[string(conflictBackends[0])]...)
		snap.RulesetHash = computeRulesetHash(snap)
		fm.attachPendingTx(&snap.Summary)
		return snap, nil
	}

	activeBackend := selectActiveBackend(probes)
	if activeBackend != "" {
		p := probes[activeBackend]
		rules := filterPortRules(markProtectedRules(p.Rules, sshPorts))
		snap.Summary.State = protocol.FirewallStateActive
		snap.Summary.Backend = activeBackend
		snap.Summary.Active = true
		snap.Summary.CanManage = true
		snap.Summary.DefaultInboundPolicy = p.DefaultInboundPolicy
		snap.Rules = rules
		snap.RulesetHash = computeRulesetHash(snap)
		fm.attachPendingTx(&snap.Summary)
		return snap, nil
	}

	inactiveBackend := selectInactiveBackend(probes)
	if inactiveBackend != "" {
		p := probes[inactiveBackend]
		rules := filterPortRules(markProtectedRules(p.Rules, sshPorts))
		snap.Summary.State = protocol.FirewallStateInactive
		snap.Summary.Backend = inactiveBackend
		snap.Summary.Active = false
		snap.Summary.CanManage = true
		snap.Summary.DefaultInboundPolicy = p.DefaultInboundPolicy
		snap.Rules = rules
		snap.RulesetHash = computeRulesetHash(snap)
		fm.attachPendingTx(&snap.Summary)
		return snap, nil
	}

	rec, opts := fm.recommendInstall()
	snap.Summary.State = protocol.FirewallStateNone
	snap.Summary.Backend = protocol.FirewallBackendNone
	snap.Summary.Active = false
	snap.Summary.CanManage = false
	snap.Summary.RecommendedInstall = rec
	snap.Summary.InstallOptions = opts
	snap.RulesetHash = computeRulesetHash(snap)
	fm.attachPendingTx(&snap.Summary)
	return snap, nil
}

func (fm *firewallManager) attachPendingTx(summary *protocol.FirewallSummary) {
	if fm.pendingTx != nil {
		summary.PendingTransactionID = fm.pendingTx.ID
		summary.PendingExpiresAt = fm.pendingTx.ExpiresAt
	}
}

func detectFirewallConflicts(probes map[protocol.FirewallBackend]backendProbe, sshPorts []int) ([]protocol.FirewallBackend, string, map[string][]protocol.FirewallRule) {
	ufwP := probes[protocol.FirewallBackendUFW]
	fwdP := probes[protocol.FirewallBackendFirewalld]
	nftP := probes[protocol.FirewallBackendNftables]
	iptP := probes[protocol.FirewallBackendIptables]

	var conflicts []protocol.FirewallBackend
	var reasons []string

	if ufwP.Active && fwdP.Active {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendUFW, protocol.FirewallBackendFirewalld)
		reasons = append(reasons, "ufw and firewalld are both active")
	}
	if ufwP.Active && nftP.Active && nftP.HasIndependentBlocking {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendUFW, protocol.FirewallBackendNftables)
		reasons = append(reasons, "ufw is active alongside an independent nftables filtering table")
	}
	if fwdP.Active && nftP.Active && nftP.HasIndependentBlocking {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables)
		reasons = append(reasons, "firewalld is active alongside an independent nftables filtering table")
	}
	if ufwP.Active && iptP.LegacyActive {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendUFW, protocol.FirewallBackendIptables)
		reasons = append(reasons, "ufw is active alongside iptables-legacy filtering rules")
	}
	if fwdP.Active && iptP.LegacyActive {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendFirewalld, protocol.FirewallBackendIptables)
		reasons = append(reasons, "firewalld is active alongside iptables-legacy filtering rules")
	}
	if iptP.LegacyActive && nftP.Active {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendNftables, protocol.FirewallBackendIptables)
		reasons = append(reasons, "iptables-legacy and nftables both have active filtering rules")
	}
	if !ufwP.Active && !fwdP.Active && nftP.Active && nftP.NativeNFTables && iptP.Active && iptP.HasIndependentBlocking {
		conflicts = appendUniqueBackend(conflicts, protocol.FirewallBackendNftables, protocol.FirewallBackendIptables)
		reasons = append(reasons, "native nftables filtering rules conflict with active iptables filtering rules")
	}

	if len(conflicts) == 0 {
		return nil, "", nil
	}

	conflictRules := make(map[string][]protocol.FirewallRule, len(conflicts))
	for _, b := range conflicts {
		p := probes[b]
		var rules []protocol.FirewallRule
		if b == protocol.FirewallBackendIptables && p.LegacyActive && len(p.LegacyRules) > 0 {
			rules = append(rules, p.LegacyRules...)
		}
		if len(rules) == 0 {
			rules = append(rules, p.Rules...)
		}
		conflictRules[string(b)] = markProtectedRules(rules, sshPorts)
	}

	return conflicts, strings.Join(reasons, "; "), conflictRules
}

func appendUniqueBackend(list []protocol.FirewallBackend, items ...protocol.FirewallBackend) []protocol.FirewallBackend {
	for _, item := range items {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}

func selectActiveBackend(probes map[protocol.FirewallBackend]backendProbe) protocol.FirewallBackend {
	if probes[protocol.FirewallBackendUFW].Active {
		return protocol.FirewallBackendUFW
	}
	if probes[protocol.FirewallBackendFirewalld].Active {
		return protocol.FirewallBackendFirewalld
	}
	nftP := probes[protocol.FirewallBackendNftables]
	iptP := probes[protocol.FirewallBackendIptables]
	if nftP.Active && (nftP.NativeNFTables || !iptP.Active) {
		return protocol.FirewallBackendNftables
	}
	if iptP.Active {
		return protocol.FirewallBackendIptables
	}
	if nftP.Active {
		return protocol.FirewallBackendNftables
	}
	return ""
}

func selectInactiveBackend(probes map[protocol.FirewallBackend]backendProbe) protocol.FirewallBackend {
	if p := probes[protocol.FirewallBackendUFW]; p.Installed && !p.Active {
		return protocol.FirewallBackendUFW
	}
	if p := probes[protocol.FirewallBackendFirewalld]; p.Installed && !p.Active {
		return protocol.FirewallBackendFirewalld
	}
	if p := probes[protocol.FirewallBackendNftables]; p.Installed && p.ServicePresent && !p.Active {
		return protocol.FirewallBackendNftables
	}
	return ""
}

func (fm *firewallManager) recommendInstall() (protocol.FirewallBackend, []protocol.FirewallBackend) {
	id, idLike := fm.readOSReleaseIDs()
	combined := strings.ToLower(id + " " + idLike)

	switch {
	case strings.Contains(combined, "alpine"):
		return protocol.FirewallBackendNftables, []protocol.FirewallBackend{protocol.FirewallBackendNftables}
	case strings.Contains(combined, "debian") || strings.Contains(combined, "ubuntu"):
		return protocol.FirewallBackendUFW, []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables}
	case strings.Contains(combined, "rhel") || strings.Contains(combined, "centos") || strings.Contains(combined, "rocky") || strings.Contains(combined, "alma") || strings.Contains(combined, "fedora"):
		return protocol.FirewallBackendFirewalld, []protocol.FirewallBackend{protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables}
	case strings.Contains(combined, "arch"):
		return protocol.FirewallBackendUFW, []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables}
	}

	switch {
	case fm.env.lookPath("apt-get"):
		return protocol.FirewallBackendUFW, []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables}
	case fm.env.lookPath("dnf") || fm.env.lookPath("yum"):
		return protocol.FirewallBackendFirewalld, []protocol.FirewallBackend{protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables}
	case fm.env.lookPath("apk"):
		return protocol.FirewallBackendNftables, []protocol.FirewallBackend{protocol.FirewallBackendNftables}
	case fm.env.lookPath("pacman"):
		return protocol.FirewallBackendUFW, []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables}
	default:
		return protocol.FirewallBackendNftables, []protocol.FirewallBackend{protocol.FirewallBackendNftables}
	}
}

func (fm *firewallManager) readOSReleaseIDs() (string, string) {
	data, err := fm.env.readFile(fm.env.osReleasePath)
	if err != nil {
		return "", ""
	}
	var id, idLike string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ID="); ok {
			id = strings.Trim(v, `"'`)
		} else if v, ok := strings.CutPrefix(line, "ID_LIKE="); ok {
			idLike = strings.Trim(v, `"'`)
		}
	}
	return id, idLike
}

func (fm *firewallManager) detectSSHPorts(ctx context.Context) []int {
	if fm.env.lookPath("sshd") {
		if out, err := fm.env.run(ctx, "sshd", "-T"); err == nil {
			if ports := parseSSHDTestPorts(out); len(ports) > 0 {
				return ports
			}
		}
	}
	if fm.env.lookPath("ss") {
		if out, err := fm.env.run(ctx, "ss", "-tlnp"); err == nil {
			if ports := parseSSOutputPorts(out); len(ports) > 0 {
				return ports
			}
		}
	}
	configured := fm.readSSHDConfigPorts()
	listening := fm.readProcNetTCPListeningPorts()
	if len(configured) > 0 && len(listening) > 0 {
		var matched []int
		for _, p := range configured {
			if slices.Contains(listening, p) {
				matched = append(matched, p)
			}
		}
		if len(matched) > 0 {
			return normalizeSortedPorts(matched)
		}
	}
	if len(configured) > 0 {
		return configured
	}
	if len(listening) > 0 && slices.Contains(listening, 22) {
		return []int{22}
	}
	return []int{22}
}

func parseSSHDTestPorts(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	return normalizeSortedPorts(ports)
}

func parseSSOutputPorts(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "sshd") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.EqualFold(fields[0], "LISTEN") {
			continue
		}
		localAddr := fields[3]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 || idx+1 >= len(localAddr) {
			continue
		}
		if p, err := strconv.Atoi(localAddr[idx+1:]); err == nil && p >= 1 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	return normalizeSortedPorts(ports)
}

func (fm *firewallManager) readSSHDConfigPorts() []int {
	if fm.env.sshdConfigPath == "" {
		return nil
	}
	data, err := fm.env.readFile(fm.env.sshdConfigPath)
	if err != nil {
		return nil
	}
	var ports []int
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	return normalizeSortedPorts(ports)
}

func (fm *firewallManager) readProcNetTCPListeningPorts() []int {
	var ports []int
	for _, path := range fm.env.procNetTCPPaths {
		data, err := fm.env.readFile(path)
		if err != nil {
			continue
		}
		ports = append(ports, parseProcNetTCPPorts(string(data))...)
	}
	return normalizeSortedPorts(ports)
}

func parseProcNetTCPPorts(content string) []int {
	var ports []int
	lines := strings.Split(content, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// st == "0A" means TCP_LISTEN
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		addrPort := fields[1]
		idx := strings.LastIndex(addrPort, ":")
		if idx < 0 || idx+1 >= len(addrPort) {
			continue
		}
		p, err := strconv.ParseUint(addrPort[idx+1:], 16, 16)
		if err == nil && p >= 1 && p <= 65535 {
			ports = append(ports, int(p))
		}
	}
	return normalizeSortedPorts(ports)
}

func normalizeSortedPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	set := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func isManagedPortRule(r protocol.FirewallRule) bool {
	if r.Direction != protocol.FirewallDirectionIn || strings.TrimSpace(r.Port) == "" {
		return false
	}
	switch r.Action {
	case protocol.FirewallActionAllow, protocol.FirewallActionDeny, protocol.FirewallActionReject:
	default:
		return false
	}
	switch r.Protocol {
	case protocol.FirewallProtocolTCP, protocol.FirewallProtocolUDP, protocol.FirewallProtocolAny:
		return true
	default:
		return false
	}
}

func filterPortRules(rules []protocol.FirewallRule) []protocol.FirewallRule {
	out := make([]protocol.FirewallRule, 0, len(rules))
	for _, r := range rules {
		if isManagedPortRule(r) {
			out = append(out, r)
		}
	}
	return out
}

func markProtectedRules(rules []protocol.FirewallRule, sshPorts []int) []protocol.FirewallRule {
	if len(rules) == 0 {
		return []protocol.FirewallRule{}
	}
	out := make([]protocol.FirewallRule, len(rules))
	for i, r := range rules {
		if !r.Protected && r.Direction == protocol.FirewallDirectionIn && r.Action == protocol.FirewallActionAllow {
			if (r.Protocol == protocol.FirewallProtocolTCP || r.Protocol == protocol.FirewallProtocolAny) && r.Port != "" && ruleCoversAnyPort(r.Port, sshPorts) {
				r.Protected = true
			}
		}
		out[i] = r
	}
	return out
}

func ruleCoversAnyPort(portExpr string, targets []int) bool {
	if len(targets) == 0 || portExpr == "" {
		return false
	}
	for _, part := range strings.Split(portExpr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		sep := ":"
		if !strings.Contains(part, ":") && strings.Contains(part, "-") {
			sep = "-"
		}
		if startStr, endStr, ok := strings.Cut(part, sep); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 == nil && err2 == nil {
				for _, t := range targets {
					if t >= start && t <= end {
						return true
					}
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err == nil && slices.Contains(targets, p) {
			return true
		}
	}
	return false
}

func computeRulesetHash(snap protocol.FirewallSnapshot) string {
	type hashPayload struct {
		State   protocol.FirewallState     `json:"state"`
		Backend protocol.FirewallBackend   `json:"backend"`
		Policy  string                     `json:"policy"`
		Rules   []protocol.FirewallRule    `json:"rules"`
	}
	rulesCopy := make([]protocol.FirewallRule, len(snap.Rules))
	copy(rulesCopy, snap.Rules)
	p := hashPayload{
		State:   snap.Summary.State,
		Backend: snap.Summary.Backend,
		Policy:  snap.Summary.DefaultInboundPolicy,
		Rules:   rulesCopy,
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ---- Input Validation ----

func validateRuleSpec(spec protocol.FirewallRuleSpec) (protocol.FirewallRuleSpec, error) {
	if spec.Direction == "" {
		spec.Direction = protocol.FirewallDirectionIn
	}
	if spec.Direction != protocol.FirewallDirectionIn {
		return spec, fmt.Errorf("only inbound port rules are managed (got direction %q)", spec.Direction)
	}

	switch spec.Action {
	case protocol.FirewallActionAllow, protocol.FirewallActionDeny, protocol.FirewallActionReject:
	default:
		return spec, fmt.Errorf("invalid firewall action %q", spec.Action)
	}

	switch spec.Protocol {
	case protocol.FirewallProtocolTCP, protocol.FirewallProtocolUDP:
	default:
		return spec, fmt.Errorf("invalid firewall protocol %q: port rules require tcp or udp", spec.Protocol)
	}

	spec.Port = strings.TrimSpace(spec.Port)
	if spec.Port == "" {
		return spec, fmt.Errorf("port is required for inbound port rule")
	}
	normalizedPort, err := validatePortExpr(spec.Port)
	if err != nil {
		return spec, err
	}
	spec.Port = normalizedPort

	spec.Source = strings.TrimSpace(spec.Source)
	inferredFamily := ""
	if spec.Source != "" {
		normSource, fam, err := validateSourceCIDR(spec.Source)
		if err != nil {
			return spec, err
		}
		spec.Source = normSource
		inferredFamily = fam
	}

	spec.Family = strings.ToLower(strings.TrimSpace(spec.Family))
	switch spec.Family {
	case "":
		if inferredFamily != "" {
			spec.Family = inferredFamily
		}
	case "ipv4", "ipv6", "inet":
		if inferredFamily != "" && spec.Family != "inet" && spec.Family != inferredFamily {
			return spec, fmt.Errorf("source %q family %s conflicts with family %q", spec.Source, inferredFamily, spec.Family)
		}
		if inferredFamily != "" && spec.Family == "inet" {
			spec.Family = inferredFamily
		}
	default:
		return spec, fmt.Errorf("invalid firewall family %q", spec.Family)
	}

	spec.Comment = strings.TrimSpace(spec.Comment)
	if err := validateSafeText(spec.Comment, "comment", 128); err != nil {
		return spec, err
	}

	return spec, nil
}

func validatePortExpr(port string) (string, error) {
	if startStr, endStr, ok := strings.Cut(port, ":"); ok {
		start, err1 := parseStrictPort(startStr)
		end, err2 := parseStrictPort(endStr)
		if err1 != nil || err2 != nil || start > end {
			return "", fmt.Errorf("invalid port range %q", port)
		}
		if start == end {
			return strconv.Itoa(start), nil
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	}
	p, err := parseStrictPort(port)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(p), nil
}

func parseStrictPort(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q out of range 1-65535", s)
	}
	return p, nil
}

func validateSourceCIDR(source string) (string, string, error) {
	if strings.ContainsAny(source, " \t\r\n;") {
		return "", "", fmt.Errorf("invalid source CIDR %q", source)
	}
	if prefix, err := netip.ParsePrefix(source); err == nil {
		addr := prefix.Addr()
		if addr.Is4In6() {
			return "", "", fmt.Errorf("invalid IPv4-mapped IPv6 CIDR %q", source)
		}
		fam := "ipv4"
		if addr.Is6() {
			fam = "ipv6"
		}
		return prefix.String(), fam, nil
	}
	if addr, err := netip.ParseAddr(source); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return "", "", fmt.Errorf("invalid source IP %q", source)
		}
		fam := "ipv4"
		if addr.Is6() {
			fam = "ipv6"
		}
		return addr.String(), fam, nil
	}
	return "", "", fmt.Errorf("invalid source IP or CIDR %q", source)
}

func validateSafeText(s, field string, maxLen int) error {
	if len(s) > maxLen {
		return fmt.Errorf("%s exceeds max length %d", field, maxLen)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains invalid control character", field)
		}
		switch r {
		case ';', '|', '&', '$', '`', '<', '>', '\\', '"', '\'':
			return fmt.Errorf("%s contains forbidden character %q", field, r)
		}
	}
	return nil
}

func validatePortSpecs(ports []protocol.FirewallPortSpec) ([]protocol.FirewallPortSpec, error) {
	out := make([]protocol.FirewallPortSpec, 0, len(ports))
	seen := make(map[string]struct{}, len(ports))
	for _, p := range ports {
		if p.Port < 1 || p.Port > 65535 {
			return nil, fmt.Errorf("invalid port %d in port list", p.Port)
		}
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto == "" {
			proto = string(protocol.FirewallProtocolTCP)
		}
		if proto != string(protocol.FirewallProtocolTCP) && proto != string(protocol.FirewallProtocolUDP) {
			return nil, fmt.Errorf("invalid port protocol %q for port %d", p.Protocol, p.Port)
		}
		tag := strings.TrimSpace(p.Tag)
		if err := validateSafeText(tag, "tag", 64); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%d/%s", p.Port, proto)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, protocol.FirewallPortSpec{
			Port:       p.Port,
			Protocol:   proto,
			Tag:        tag,
			SourceType: strings.TrimSpace(p.SourceType),
		})
	}
	return out, nil
}

func normalizePolicyInput(policy string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(policy))
	switch p {
	case "", "allow", "accept":
		if p == "accept" {
			return "allow", nil
		}
		return p, nil
	case "deny", "drop":
		return "deny", nil
	case "reject":
		return "reject", nil
	default:
		return "", fmt.Errorf("invalid default inbound policy %q", policy)
	}
}

// ---- Mutations & Safety Guardrails ----

func (fm *firewallManager) requirePreWriteChecksLocked(ctx context.Context, expectedHash string) (protocol.FirewallSnapshot, error) {
	if fm.pendingTx != nil {
		return protocol.FirewallSnapshot{}, fmt.Errorf("pending firewall transaction %s must be confirmed or rolled back first", fm.pendingTx.ID)
	}
	snap, err := fm.inspectLocked(ctx)
	if err != nil {
		return snap, err
	}
	if snap.Summary.State == protocol.FirewallStateConflict {
		return snap, fmt.Errorf("conflict: %s", snap.Summary.ConflictReason)
	}
	if expectedHash != "" && expectedHash != snap.RulesetHash {
		return snap, fmt.Errorf("ruleset changed: expected hash %s does not match current %s; please refresh", expectedHash, snap.RulesetHash)
	}
	return snap, nil
}

func (fm *firewallManager) UpsertRule(ctx context.Context, cmd protocol.FirewallUpsertRuleCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	spec, err := validateRuleSpec(cmd.Spec)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	snap, err := fm.requirePreWriteChecksLocked(ctx, cmd.ExpectedHash)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateNone || !snap.Summary.CanManage {
		return protocol.FirewallMutationResult{}, fmt.Errorf("no manageable firewall backend available (state=%s)", snap.Summary.State)
	}

	drv := fm.drivers[snap.Summary.Backend]
	if drv == nil {
		return protocol.FirewallMutationResult{}, fmt.Errorf("unsupported firewall backend %q", snap.Summary.Backend)
	}

	var existing *protocol.FirewallRule
	if cmd.RuleID != "" {
		found, ok := findRuleByID(snap.Rules, cmd.RuleID)
		if !ok {
			return protocol.FirewallMutationResult{}, fmt.Errorf("rule %q not found; please refresh", cmd.RuleID)
		}
		if !found.Editable {
			return protocol.FirewallMutationResult{}, fmt.Errorf("rule %q is read-only (%s)", cmd.RuleID, found.Origin)
		}
		existing = &found
	}

	highRisk := isUpsertHighRisk(existing, spec, snap.Summary.ProtectedSSHPorts)
	if highRisk && !cmd.HighRiskConfirmed {
		return protocol.FirewallMutationResult{}, errors.New("high risk: modifying or blocking a protected SSH port rule requires high_risk_confirmed")
	}

	backup, backupPath, err := fm.saveBackupLocked(ctx, drv, snap)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	if err := drv.UpsertRule(ctx, existing, spec); err != nil {
		_ = drv.RestoreBackup(ctx, backup)
		return protocol.FirewallMutationResult{}, err
	}

	if highRisk {
		return fm.beginRollbackTxLocked(ctx, snap.Summary.Backend, backup, backupPath)
	}

	if err := drv.Persist(ctx); err != nil {
		return protocol.FirewallMutationResult{}, fmt.Errorf("persist firewall rules: %w", err)
	}
	newSnap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{Snapshot: newSnap}, nil
}

func (fm *firewallManager) DeleteRule(ctx context.Context, cmd protocol.FirewallDeleteRuleCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if strings.TrimSpace(cmd.RuleID) == "" {
		return protocol.FirewallMutationResult{}, errors.New("rule_id is required")
	}

	snap, err := fm.requirePreWriteChecksLocked(ctx, cmd.ExpectedHash)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateNone || !snap.Summary.CanManage {
		return protocol.FirewallMutationResult{}, fmt.Errorf("no manageable firewall backend available (state=%s)", snap.Summary.State)
	}

	rule, ok := findRuleByID(snap.Rules, cmd.RuleID)
	if !ok {
		return protocol.FirewallMutationResult{}, fmt.Errorf("rule %q not found; please refresh", cmd.RuleID)
	}
	if !rule.Deletable {
		return protocol.FirewallMutationResult{}, fmt.Errorf("rule %q is read-only (%s) and cannot be deleted", cmd.RuleID, rule.Origin)
	}

	highRisk := rule.Protected
	if highRisk && !cmd.HighRiskConfirmed {
		return protocol.FirewallMutationResult{}, errors.New("high risk: deleting a protected SSH port rule requires high_risk_confirmed")
	}

	drv := fm.drivers[snap.Summary.Backend]
	backup, backupPath, err := fm.saveBackupLocked(ctx, drv, snap)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	if err := drv.DeleteRule(ctx, rule); err != nil {
		_ = drv.RestoreBackup(ctx, backup)
		return protocol.FirewallMutationResult{}, err
	}

	if highRisk {
		return fm.beginRollbackTxLocked(ctx, snap.Summary.Backend, backup, backupPath)
	}

	if err := drv.Persist(ctx); err != nil {
		return protocol.FirewallMutationResult{}, fmt.Errorf("persist firewall rules: %w", err)
	}
	newSnap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{Snapshot: newSnap}, nil
}

func (fm *firewallManager) SyncPorts(ctx context.Context, cmd protocol.FirewallSyncPortsCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	ports, err := validatePortSpecs(cmd.Ports)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	snap, err := fm.requirePreWriteChecksLocked(ctx, cmd.ExpectedHash)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateNone || !snap.Summary.CanManage {
		return protocol.FirewallMutationResult{}, fmt.Errorf("no manageable firewall backend available (state=%s)", snap.Summary.State)
	}

	drv := fm.drivers[snap.Summary.Backend]
	backup, _, err := fm.saveBackupLocked(ctx, drv, snap)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	if err := drv.SyncPorts(ctx, snap, ports); err != nil {
		_ = drv.RestoreBackup(ctx, backup)
		return protocol.FirewallMutationResult{}, err
	}
	if err := drv.Persist(ctx); err != nil {
		return protocol.FirewallMutationResult{}, fmt.Errorf("persist firewall rules: %w", err)
	}
	newSnap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{Snapshot: newSnap}, nil
}

func (fm *firewallManager) SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	policy, err := normalizePolicyInput(cmd.DefaultInboundPolicy)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	cmd.DefaultInboundPolicy = policy

	allowPorts, err := validatePortSpecs(cmd.AllowPorts)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	cmd.AllowPorts = allowPorts

	if cmd.Enabled == nil && cmd.DefaultInboundPolicy == "" {
		return protocol.FirewallMutationResult{}, errors.New("enabled or default_inbound_policy must be specified")
	}

	snap, err := fm.requirePreWriteChecksLocked(ctx, cmd.ExpectedHash)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateNone || !snap.Summary.CanManage {
		return protocol.FirewallMutationResult{}, fmt.Errorf("no manageable firewall backend available (state=%s)", snap.Summary.State)
	}

	drv := fm.drivers[snap.Summary.Backend]
	backup, backupPath, err := fm.saveBackupLocked(ctx, drv, snap)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}

	if err := drv.SetState(ctx, cmd, snap.Summary.ProtectedSSHPorts, true); err != nil {
		_ = drv.RestoreBackup(ctx, backup)
		return protocol.FirewallMutationResult{}, err
	}

	return fm.beginRollbackTxLocked(ctx, snap.Summary.Backend, backup, backupPath)
}

func (fm *firewallManager) Install(ctx context.Context, cmd protocol.FirewallInstallCmd, progress func(string, string)) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	targetBackend := protocol.FirewallBackend(strings.ToLower(strings.TrimSpace(cmd.Backend)))
	switch targetBackend {
	case protocol.FirewallBackendUFW, protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables:
	default:
		return protocol.FirewallMutationResult{}, fmt.Errorf("unsupported install backend %q (allowed: ufw, firewalld, nftables)", cmd.Backend)
	}

	allowPorts, err := validatePortSpecs(cmd.AllowPorts)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	cmd.AllowPorts = allowPorts

	snap, err := fm.requirePreWriteChecksLocked(ctx, "")
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateActive {
		return protocol.FirewallMutationResult{}, fmt.Errorf("firewall backend %s is already active", snap.Summary.Backend)
	}

	drv := fm.drivers[targetBackend]
	backup, backupPath, err := fm.saveBackupLocked(ctx, drv, snap)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	if snap.Summary.State == protocol.FirewallStateNone {
		backup.WasNone = true
		backup.WasActive = false
		backup.WasEnabled = false
	}

	if err := drv.Install(ctx, cmd, snap.Summary.ProtectedSSHPorts, progress); err != nil {
		_ = drv.RestoreBackup(ctx, backup)
		return protocol.FirewallMutationResult{}, err
	}

	if cmd.Enable {
		return fm.beginRollbackTxLocked(ctx, targetBackend, backup, backupPath)
	}

	newSnap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{Snapshot: newSnap}, nil
}

func (fm *firewallManager) Confirm(ctx context.Context, cmd protocol.FirewallTransactionCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if fm.pendingTx == nil {
		return protocol.FirewallMutationResult{}, errors.New("no pending firewall transaction to confirm")
	}
	if cmd.TransactionID == "" || cmd.TransactionID != fm.pendingTx.ID {
		return protocol.FirewallMutationResult{}, fmt.Errorf("transaction %q does not match pending transaction %q", cmd.TransactionID, fm.pendingTx.ID)
	}

	tx := fm.pendingTx
	if tx.Timer != nil {
		tx.Timer.Stop()
	}
	fm.pendingTx = nil

	drv := fm.drivers[tx.Backend]
	if drv != nil {
		if err := drv.Persist(ctx); err != nil {
			return protocol.FirewallMutationResult{}, fmt.Errorf("persist confirmed firewall state: %w", err)
		}
	}

	snap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{
		Snapshot:       snap,
		PendingConfirm: false,
	}, nil
}

func (fm *firewallManager) Rollback(ctx context.Context, cmd protocol.FirewallTransactionCmd) (protocol.FirewallMutationResult, error) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if fm.pendingTx == nil {
		return protocol.FirewallMutationResult{}, errors.New("no pending firewall transaction to roll back")
	}
	if cmd.TransactionID != "" && cmd.TransactionID != fm.pendingTx.ID {
		return protocol.FirewallMutationResult{}, fmt.Errorf("transaction %q does not match pending transaction %q", cmd.TransactionID, fm.pendingTx.ID)
	}

	tx := fm.pendingTx
	if tx.Timer != nil {
		tx.Timer.Stop()
	}
	fm.pendingTx = nil

	drv := fm.drivers[tx.Backend]
	if drv != nil {
		if err := drv.RestoreBackup(ctx, tx.Backup); err != nil {
			return protocol.FirewallMutationResult{}, fmt.Errorf("restore firewall backup: %w", err)
		}
	}

	snap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{
		Snapshot:       snap,
		PendingConfirm: false,
		Warnings:       []string{fmt.Sprintf("rolled back transaction %s", tx.ID)},
	}, nil
}

func (fm *firewallManager) saveBackupLocked(ctx context.Context, drv firewallDriver, snap protocol.FirewallSnapshot) (backendBackup, string, error) {
	backup, err := drv.CaptureBackup(ctx)
	if err != nil {
		return backendBackup{}, "", fmt.Errorf("capture firewall backup: %w", err)
	}
	backup.CreatedAt = fm.env.now().Unix()
	if snap.Summary.State == protocol.FirewallStateNone {
		backup.WasNone = true
	}

	if err := fm.env.mkdirAll(fm.env.backupDir, 0o700); err != nil {
		return backendBackup{}, "", fmt.Errorf("create firewall backup dir: %w", err)
	}
	name := fmt.Sprintf("backup-%d-%s.json", fm.env.now().UnixNano(), randomHex(4))
	path := filepath.Join(fm.env.backupDir, name)
	raw, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return backendBackup{}, "", err
	}
	if err := fm.env.writeFile(path, raw, 0o600); err != nil {
		return backendBackup{}, "", fmt.Errorf("write firewall backup: %w", err)
	}
	return backup, path, nil
}

func (fm *firewallManager) beginRollbackTxLocked(ctx context.Context, backend protocol.FirewallBackend, backup backendBackup, backupPath string) (protocol.FirewallMutationResult, error) {
	txID := fmt.Sprintf("fwtx-%d-%s", fm.env.now().Unix(), randomHex(4))
	expiresAt := fm.env.now().Add(fm.env.rollbackDuration).Unix()

	tx := &pendingFirewallTx{
		ID:         txID,
		Backend:    backend,
		ExpiresAt:  expiresAt,
		Backup:     backup,
		BackupPath: backupPath,
	}
	tx.Timer = time.AfterFunc(fm.env.rollbackDuration, func() {
		fm.expireTransaction(txID)
	})
	fm.pendingTx = tx

	newSnap, err := fm.inspectLocked(ctx)
	if err != nil {
		return protocol.FirewallMutationResult{}, err
	}
	return protocol.FirewallMutationResult{
		Snapshot:        newSnap,
		PendingConfirm:  true,
		TransactionID:   txID,
		RollbackSeconds: defaultFirewallRollbackSeconds,
		ExpiresAt:       expiresAt,
	}, nil
}

func (fm *firewallManager) expireTransaction(txID string) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if fm.closed || fm.pendingTx == nil || fm.pendingTx.ID != txID {
		return
	}
	tx := fm.pendingTx
	fm.pendingTx = nil
	drv := fm.drivers[tx.Backend]
	if drv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = drv.RestoreBackup(ctx, tx.Backup)
	}
}

func findRuleByID(rules []protocol.FirewallRule, id string) (protocol.FirewallRule, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return protocol.FirewallRule{}, false
}

func isUpsertHighRisk(existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec, sshPorts []int) bool {
	if existing != nil && existing.Protected {
		// Changing action, protocol, direction, or removing SSH port coverage on a protected rule is high risk.
		if spec.Direction != protocol.FirewallDirectionIn || spec.Action != protocol.FirewallActionAllow ||
			(spec.Protocol != protocol.FirewallProtocolTCP && spec.Protocol != protocol.FirewallProtocolAny) ||
			!ruleCoversAnyPort(spec.Port, sshPorts) {
			return true
		}
	}
	if spec.Direction == protocol.FirewallDirectionIn && (spec.Action == protocol.FirewallActionDeny || spec.Action == protocol.FirewallActionReject) {
		if spec.Protocol == protocol.FirewallProtocolTCP || spec.Protocol == protocol.FirewallProtocolAny {
			if spec.Port == "" || ruleCoversAnyPort(spec.Port, sshPorts) {
				return true
			}
		}
	}
	return false
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func shortHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

const panelCommentPrefix = "singbox-panel:"

func panelTagComment(p protocol.FirewallPortSpec) string {
	tag := strings.TrimSpace(p.Tag)
	if tag == "" {
		tag = fmt.Sprintf("port-%d-%s", p.Port, p.Protocol)
	}
	if strings.HasPrefix(tag, panelCommentPrefix) {
		return tag
	}
	return panelCommentPrefix + tag
}

func isPanelComment(comment string) bool {
	return strings.HasPrefix(strings.TrimSpace(comment), panelCommentPrefix)
}

func splitQuotedArgs(line string) []string {
	var args []string
	var cur bytes.Buffer
	inQuote := false
	quoteChar := byte(0)
	escaped := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if inQuote {
			if c == quoteChar {
				inQuote = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = true
			quoteChar = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func installPackage(ctx context.Context, env firewallEnv, pkg string, progress func(string, string)) error {
	emit := func(line string) {
		if progress != nil && line != "" {
			progress(line, "stdout")
		}
	}
	switch {
	case env.lookPath("apt-get"):
		emit("updating apt package index...")
		if out, err := env.run(ctx, "apt-get", "update"); err != nil {
			return fmt.Errorf("apt-get update: %w: %s", err, out)
		}
		emit("installing " + pkg + " via apt-get...")
		if out, err := env.run(ctx, "apt-get", "install", "-y", pkg); err != nil {
			return fmt.Errorf("apt-get install %s: %w: %s", pkg, err, out)
		}
		return nil
	case env.lookPath("dnf"):
		emit("installing " + pkg + " via dnf...")
		if out, err := env.run(ctx, "dnf", "install", "-y", pkg); err != nil {
			return fmt.Errorf("dnf install %s: %w: %s", pkg, err, out)
		}
		return nil
	case env.lookPath("yum"):
		emit("installing " + pkg + " via yum...")
		if out, err := env.run(ctx, "yum", "install", "-y", pkg); err != nil {
			return fmt.Errorf("yum install %s: %w: %s", pkg, err, out)
		}
		return nil
	case env.lookPath("apk"):
		emit("installing " + pkg + " via apk...")
		if out, err := env.run(ctx, "apk", "add", "--no-cache", pkg); err != nil {
			return fmt.Errorf("apk add %s: %w: %s", pkg, err, out)
		}
		return nil
	case env.lookPath("pacman"):
		emit("installing " + pkg + " via pacman...")
		if out, err := env.run(ctx, "pacman", "-S", "--noconfirm", pkg); err != nil {
			return fmt.Errorf("pacman -S %s: %w: %s", pkg, err, out)
		}
		return nil
	default:
		return fmt.Errorf("no supported package manager found to install %s", pkg)
	}
}
