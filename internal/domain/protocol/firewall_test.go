package protocol

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestFirewallCommandConstantsAndEnvelope(t *testing.T) {
	cases := []struct {
		msgType MessageType
		want    string
	}{
		{CmdFirewallGet, "firewall_get"},
		{CmdFirewallUpsertRule, "firewall_upsert_rule"},
		{CmdFirewallDeleteRule, "firewall_delete_rule"},
		{CmdFirewallSyncPorts, "firewall_sync_ports"},
		{CmdFirewallSetState, "firewall_set_state"},
		{CmdFirewallInstall, "firewall_install"},
		{CmdFirewallConfirm, "firewall_confirm"},
		{CmdFirewallRollback, "firewall_rollback"},
	}
	for _, tc := range cases {
		if string(tc.msgType) != tc.want {
			t.Fatalf("command constant = %q, want %q", tc.msgType, tc.want)
		}
		env, err := NewEnvelope(tc.msgType, "cmd-1", FirewallTransactionCmd{TransactionID: "tx-123"})
		if err != nil {
			t.Fatalf("NewEnvelope(%s): %v", tc.msgType, err)
		}
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("json.Marshal(env): %v", err)
		}
		var decoded Envelope
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("json.Unmarshal(env): %v", err)
		}
		if decoded.Type != tc.msgType || decoded.ID != "cmd-1" {
			t.Fatalf("decoded envelope = %+v, want type=%s id=cmd-1", decoded, tc.msgType)
		}
		var tx FirewallTransactionCmd
		if err := decoded.Decode(&tx); err != nil {
			t.Fatalf("decoded.Decode: %v", err)
		}
		if tx.TransactionID != "tx-123" {
			t.Fatalf("TransactionID = %q, want tx-123", tx.TransactionID)
		}
	}
}

func TestLegacyAgentWithoutFirewallFieldBackwardCompatibility(t *testing.T) {
	legacyRegisterJSON := `{
		"agent_version": "1.0.13",
		"hostname": "node-1",
		"os": "linux",
		"arch": "amd64",
		"kernel": "6.1.0",
		"public_ip": "1.2.3.4",
		"singbox_installed": true,
		"singbox_version": "1.11.0"
	}`
	var reg RegisterEvt
	if err := json.Unmarshal([]byte(legacyRegisterJSON), &reg); err != nil {
		t.Fatalf("unmarshal legacy RegisterEvt: %v", err)
	}
	if reg.Firewall != nil {
		t.Fatalf("expected nil Firewall for legacy RegisterEvt, got %+v", reg.Firewall)
	}
	outReg, err := json.Marshal(reg)
	if err != nil {
		t.Fatalf("marshal RegisterEvt: %v", err)
	}
	if strings.Contains(string(outReg), `"firewall"`) {
		t.Fatalf("expected firewall field to be omitted when nil, got %s", string(outReg))
	}

	legacyStatusJSON := `{
		"agent_version": "1.0.13",
		"singbox_installed": true,
		"singbox_version": "1.11.0",
		"service_active": true,
		"service_enabled": true,
		"has_config": true
	}`
	var status StatusData
	if err := json.Unmarshal([]byte(legacyStatusJSON), &status); err != nil {
		t.Fatalf("unmarshal legacy StatusData: %v", err)
	}
	if status.Firewall != nil {
		t.Fatalf("expected nil Firewall for legacy StatusData, got %+v", status.Firewall)
	}
	outStatus, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal StatusData: %v", err)
	}
	if strings.Contains(string(outStatus), `"firewall"`) {
		t.Fatalf("expected firewall field to be omitted when nil, got %s", string(outStatus))
	}
}

func TestRegisterAndStatusWithFirewallSummary(t *testing.T) {
	summary := &FirewallSummary{
		State:                FirewallStateConflict,
		Backend:              FirewallBackendUFW,
		Active:               true,
		InstalledBackends:    []FirewallBackend{FirewallBackendUFW, FirewallBackendFirewalld},
		ConflictBackends:     []FirewallBackend{FirewallBackendUFW, FirewallBackendFirewalld},
		ConflictReason:       "multiple active firewall services detected",
		RecommendedInstall:   FirewallBackendUFW,
		InstallOptions:       []FirewallBackend{FirewallBackendUFW, FirewallBackendNftables},
		CanManage:            false,
		DefaultInboundPolicy: string(FirewallActionDeny),
		ProtectedSSHPorts:    []int{22, 2222},
		PendingTransactionID: "tx-pending-1",
		PendingExpiresAt:     1735689600,
	}

	reg := RegisterEvt{
		AgentVersion:     "1.1.0",
		Hostname:         "node-fw",
		OS:               "linux",
		Arch:             "amd64",
		Kernel:           "6.8.0",
		SingboxInstalled: true,
		Firewall:         summary,
	}
	rawReg, err := json.Marshal(reg)
	if err != nil {
		t.Fatalf("marshal RegisterEvt: %v", err)
	}
	var gotReg RegisterEvt
	if err := json.Unmarshal(rawReg, &gotReg); err != nil {
		t.Fatalf("unmarshal RegisterEvt: %v", err)
	}
	if !reflect.DeepEqual(gotReg.Firewall, summary) {
		t.Fatalf("RegisterEvt.Firewall mismatch:\ngot:  %+v\nwant: %+v", gotReg.Firewall, summary)
	}

	status := StatusData{
		AgentVersion:     "1.1.0",
		SingboxInstalled: true,
		SingboxVersion:   "1.11.0",
		ServiceActive:    true,
		ServiceEnabled:   true,
		HasConfig:        true,
		Firewall:         summary,
	}
	rawStatus, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal StatusData: %v", err)
	}
	var gotStatus StatusData
	if err := json.Unmarshal(rawStatus, &gotStatus); err != nil {
		t.Fatalf("unmarshal StatusData: %v", err)
	}
	if !reflect.DeepEqual(gotStatus.Firewall, summary) {
		t.Fatalf("StatusData.Firewall mismatch:\ngot:  %+v\nwant: %+v", gotStatus.Firewall, summary)
	}
}

func TestFirewallSnapshotAndPayloadsJSONRoundTrip(t *testing.T) {
	rule := FirewallRule{
		ID:        "ufw:1",
		Backend:   FirewallBackendUFW,
		Origin:    FirewallRuleOriginPanel,
		Direction: FirewallDirectionIn,
		Action:    FirewallActionAllow,
		Protocol:  FirewallProtocolTCP,
		Port:      "443",
		Source:    "0.0.0.0/0",
		Family:    "ipv4",
		Comment:   "singbox-panel:vless-443",
		Raw:       "443/tcp ALLOW IN Anywhere",
		Editable:  true,
		Deletable: true,
		Protected: false,
		Table:     "inet filter",
		Chain:     "input",
		Handle:    "17",
	}

	snapshot := FirewallSnapshot{
		Summary: FirewallSummary{
			State:                FirewallStateActive,
			Backend:              FirewallBackendUFW,
			Active:               true,
			InstalledBackends:    []FirewallBackend{FirewallBackendUFW},
			CanManage:            true,
			DefaultInboundPolicy: "deny",
			ProtectedSSHPorts:    []int{22},
		},
		RulesetHash: "sha256:abc123",
		Rules:       []FirewallRule{rule},
		ConflictRules: map[string][]FirewallRule{
			string(FirewallBackendIptables): {
				{
					ID:        "iptables:1",
					Backend:   FirewallBackendIptables,
					Origin:    FirewallRuleOriginSystem,
					Direction: FirewallDirectionForward,
					Action:    FirewallActionReject,
					Protocol:  FirewallProtocolICMP,
					Editable:  false,
					Deletable: false,
					Protected: true,
				},
			},
		},
	}

	result := FirewallMutationResult{
		Snapshot:        snapshot,
		PendingConfirm:  true,
		TransactionID:   "tx-42",
		RollbackSeconds: 60,
		ExpiresAt:       1735689660,
		Warnings:        []string{"default inbound policy changed to deny"},
	}

	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal FirewallMutationResult: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("unmarshal generic map: %v", err)
	}
	for _, key := range []string{"snapshot", "pending_confirm", "transaction_id", "rollback_seconds", "expires_at", "warnings"} {
		if _, ok := generic[key]; !ok {
			t.Fatalf("missing expected snake_case key %q in %s", key, string(raw))
		}
	}

	var decodedResult FirewallMutationResult
	if err := json.Unmarshal(raw, &decodedResult); err != nil {
		t.Fatalf("unmarshal FirewallMutationResult: %v", err)
	}
	if !reflect.DeepEqual(decodedResult, result) {
		t.Fatalf("FirewallMutationResult mismatch:\ngot:  %+v\nwant: %+v", decodedResult, result)
	}

	enabled := true
	upsert := FirewallUpsertRuleCmd{
		RuleID:            "ufw:1",
		ExpectedHash:      "sha256:abc123",
		HighRiskConfirmed: true,
		Spec: FirewallRuleSpec{
			Direction: FirewallDirectionOut,
			Action:    FirewallActionDeny,
			Protocol:  FirewallProtocolUDP,
			Port:      "5353",
			Source:    "10.0.0.0/8",
			Family:    "ipv4",
			Comment:   "block mdns",
		},
	}
	delCmd := FirewallDeleteRuleCmd{
		RuleID:            "ufw:1",
		ExpectedHash:      "sha256:abc123",
		HighRiskConfirmed: true,
	}
	syncCmd := FirewallSyncPortsCmd{
		Ports: []FirewallPortSpec{
			{Port: 443, Protocol: "tcp", Tag: "vless-in", SourceType: "inbound"},
			{Port: 8443, Protocol: "udp", Tag: "hy2-in", SourceType: "forward"},
		},
		ExpectedHash: "sha256:abc123",
	}
	setStateCmd := FirewallSetStateCmd{
		Enabled:              &enabled,
		DefaultInboundPolicy: "deny",
		AllowPorts:           syncCmd.Ports,
		ExpectedHash:         "sha256:abc123",
		HighRiskConfirmed:    true,
	}
	installCmd := FirewallInstallCmd{
		Backend:    string(FirewallBackendNftables),
		AllowPorts: syncCmd.Ports,
		Enable:     true,
	}

	assertRoundTrip(t, upsert)
	assertRoundTrip(t, delCmd)
	assertRoundTrip(t, syncCmd)
	assertRoundTrip(t, setStateCmd)
	assertRoundTrip(t, installCmd)

	// Verify Enabled=nil omits "enabled" in FirewallSetStateCmd.
	nilEnabledRaw, err := json.Marshal(FirewallSetStateCmd{DefaultInboundPolicy: "allow"})
	if err != nil {
		t.Fatalf("marshal FirewallSetStateCmd with nil Enabled: %v", err)
	}
	if strings.Contains(string(nilEnabledRaw), `"enabled"`) {
		t.Fatalf("expected enabled to be omitted when nil, got %s", string(nilEnabledRaw))
	}
}

func assertRoundTrip[T any](t *testing.T, v T) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var got T
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal %T: %v", v, err)
	}
	if !reflect.DeepEqual(got, v) {
		t.Fatalf("%T round-trip mismatch:\ngot:  %+v\nwant: %+v", v, got, v)
	}
}
