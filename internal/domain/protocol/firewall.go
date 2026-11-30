package protocol

// FirewallBackend identifies the detected or managed host firewall implementation.
type FirewallBackend string

const (
	FirewallBackendUFW       FirewallBackend = "ufw"
	FirewallBackendFirewalld FirewallBackend = "firewalld"
	FirewallBackendNftables  FirewallBackend = "nftables"
	FirewallBackendIptables  FirewallBackend = "iptables"
	FirewallBackendNone      FirewallBackend = "none"
)

// FirewallState describes the overall host firewall operational state.
type FirewallState string

const (
	FirewallStateActive   FirewallState = "active"
	FirewallStateInactive FirewallState = "inactive"
	FirewallStateNone     FirewallState = "none"
	FirewallStateConflict FirewallState = "conflict"
)

// FirewallRuleOrigin distinguishes rules managed by the panel from pre-existing
// user rules or OS/container system rules.
type FirewallRuleOrigin string

const (
	FirewallRuleOriginPanel  FirewallRuleOrigin = "panel"
	FirewallRuleOriginUser   FirewallRuleOrigin = "user"
	FirewallRuleOriginSystem FirewallRuleOrigin = "system"
)

// FirewallAction defines the packet disposition of a firewall rule.
type FirewallAction string

const (
	FirewallActionAllow  FirewallAction = "allow"
	FirewallActionDeny   FirewallAction = "deny"
	FirewallActionReject FirewallAction = "reject"
)

// FirewallDirection specifies traffic direction for a rule.
type FirewallDirection string

const (
	FirewallDirectionIn      FirewallDirection = "in"
	FirewallDirectionOut     FirewallDirection = "out"
	FirewallDirectionForward FirewallDirection = "forward"
)

// FirewallProtocol specifies transport protocol matching for a rule.
type FirewallProtocol string

const (
	FirewallProtocolTCP  FirewallProtocol = "tcp"
	FirewallProtocolUDP  FirewallProtocol = "udp"
	FirewallProtocolAny  FirewallProtocol = "any"
	FirewallProtocolICMP FirewallProtocol = "icmp"
)

// FirewallSummary summarizes the host firewall capabilities, state, and pending
// confirmation transaction for RegisterEvt, StatusData, and FirewallSnapshot.
type FirewallSummary struct {
	State                FirewallState     `json:"state"`
	Backend              FirewallBackend   `json:"backend"`
	Active               bool              `json:"active"`
	InstalledBackends    []FirewallBackend `json:"installed_backends,omitempty"`
	ConflictBackends     []FirewallBackend `json:"conflict_backends,omitempty"`
	ConflictReason       string            `json:"conflict_reason,omitempty"`
	RecommendedInstall   FirewallBackend   `json:"recommended_install,omitempty"`
	InstallOptions       []FirewallBackend `json:"install_options,omitempty"`
	CanManage            bool              `json:"can_manage"`
	DefaultInboundPolicy string            `json:"default_inbound_policy,omitempty"`
	ProtectedSSHPorts    []int             `json:"protected_ssh_ports,omitempty"`
	PendingTransactionID string            `json:"pending_transaction_id,omitempty"`
	PendingExpiresAt     int64             `json:"pending_expires_at,omitempty"`
}

// FirewallRule represents one normalized firewall rule reported by the Agent.
type FirewallRule struct {
	ID        string             `json:"id"`
	Backend   FirewallBackend    `json:"backend"`
	Origin    FirewallRuleOrigin `json:"origin"`
	Direction FirewallDirection  `json:"direction"`
	Action    FirewallAction     `json:"action"`
	Protocol  FirewallProtocol   `json:"protocol"`
	Port      string             `json:"port,omitempty"`
	Source    string             `json:"source,omitempty"`
	Family    string             `json:"family,omitempty"`
	Comment   string             `json:"comment,omitempty"`
	Raw       string             `json:"raw,omitempty"`
	Editable  bool               `json:"editable"`
	Deletable bool               `json:"deletable"`
	Protected bool               `json:"protected,omitempty"`
	Table     string             `json:"table,omitempty"`
	Chain     string             `json:"chain,omitempty"`
	Handle    string             `json:"handle,omitempty"`
}

// FirewallSnapshot carries the full firewall summary and rule listing.
type FirewallSnapshot struct {
	Summary       FirewallSummary           `json:"summary"`
	RulesetHash   string                    `json:"ruleset_hash"`
	Rules         []FirewallRule            `json:"rules"`
	ConflictRules map[string][]FirewallRule `json:"conflict_rules,omitempty"`
}

// FirewallRuleSpec describes the mutable attributes of a firewall rule.
type FirewallRuleSpec struct {
	Direction FirewallDirection `json:"direction"`
	Action    FirewallAction    `json:"action"`
	Protocol  FirewallProtocol  `json:"protocol"`
	Port      string            `json:"port,omitempty"`
	Source    string            `json:"source,omitempty"`
	Family    string            `json:"family,omitempty"`
	Comment   string            `json:"comment,omitempty"`
}

// FirewallUpsertRuleCmd creates or updates a single firewall rule.
type FirewallUpsertRuleCmd struct {
	RuleID            string           `json:"rule_id,omitempty"`
	ExpectedHash      string           `json:"expected_hash,omitempty"`
	HighRiskConfirmed bool             `json:"high_risk_confirmed,omitempty"`
	Spec              FirewallRuleSpec `json:"spec"`
}

// FirewallDeleteRuleCmd removes a firewall rule by ID.
type FirewallDeleteRuleCmd struct {
	RuleID            string `json:"rule_id"`
	ExpectedHash      string `json:"expected_hash,omitempty"`
	HighRiskConfirmed bool   `json:"high_risk_confirmed,omitempty"`
}

// FirewallPortSpec describes a service port managed or allowed by the panel.
type FirewallPortSpec struct {
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Tag        string `json:"tag,omitempty"`
	SourceType string `json:"source_type,omitempty"`
}

// FirewallSyncPortsCmd reconciles panel-managed service ports with the firewall.
type FirewallSyncPortsCmd struct {
	Ports        []FirewallPortSpec `json:"ports"`
	ExpectedHash string             `json:"expected_hash,omitempty"`
}

// FirewallSetStateCmd changes firewall enablement and default inbound policy.
type FirewallSetStateCmd struct {
	Enabled              *bool              `json:"enabled,omitempty"`
	DefaultInboundPolicy string             `json:"default_inbound_policy,omitempty"`
	AllowPorts           []FirewallPortSpec `json:"allow_ports,omitempty"`
	ExpectedHash         string             `json:"expected_hash,omitempty"`
	HighRiskConfirmed    bool               `json:"high_risk_confirmed,omitempty"`
}

// FirewallInstallCmd installs and optionally enables a supported firewall backend.
type FirewallInstallCmd struct {
	Backend    string             `json:"backend"`
	AllowPorts []FirewallPortSpec `json:"allow_ports,omitempty"`
	Enable     bool               `json:"enable"`
}

// FirewallTransactionCmd confirms or rolls back a pending firewall transaction.
type FirewallTransactionCmd struct {
	TransactionID string `json:"transaction_id"`
}

// FirewallMutationResult is returned in CommandResultEvt.Data for firewall mutations.
type FirewallMutationResult struct {
	Snapshot        FirewallSnapshot `json:"snapshot"`
	PendingConfirm  bool             `json:"pending_confirm"`
	TransactionID   string           `json:"transaction_id,omitempty"`
	RollbackSeconds int              `json:"rollback_seconds,omitempty"`
	ExpiresAt       int64            `json:"expires_at,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
}
