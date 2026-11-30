package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

const (
	firewallReadTimeout    = 20 * time.Second
	firewallMutateTimeout  = 30 * time.Second
	firewallStateTimeout   = 45 * time.Second
	firewallInstallTimeout = 3*time.Minute + 30*time.Second
)

// FirewallPortDiagnostic describes whether one required panel port is allowed
// by the host's active firewall ruleset.
type FirewallPortDiagnostic struct {
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Tag        string `json:"tag,omitempty"`
	SourceType string `json:"source_type,omitempty"`
	Status     string `json:"status"` // allowed | blocked | inactive | unknown
	Reason     string `json:"reason,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
}

type firewallSettingsReq struct {
	FirewallMode     *string `json:"firewall_mode"`
	FirewallAutoSync *bool   `json:"firewall_auto_sync"`
}

type firewallDeleteRuleReq struct {
	ExpectedHash      string `json:"expected_hash"`
	HighRiskConfirmed bool   `json:"high_risk_confirmed"`
}

type firewallSyncPortsReq struct {
	Ports        []protocol.FirewallPortSpec `json:"ports"`
	ExpectedHash string                      `json:"expected_hash"`
}

// getServerFirewall queries the Agent for a live firewall snapshot, syncs its
// summary to the server row, and computes per-port diagnostics.
func (a *App) getServerFirewall(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	requiredPorts, err := deriveServerFirewallPorts(a.db, srv)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "推导节点所需端口失败: " + err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), firewallReadTimeout)
	defer cancel()
	res, err := a.hub.SendCommand(ctx, id, protocol.CmdFirewallGet, nil)
	if err != nil {
		if isUnknownCommandError(err) {
			c.JSON(http.StatusOK, gin.H{
				"snapshot":           nil,
				"required_ports":     requiredPorts,
				"port_diagnostics":   diagnoseFirewallPorts(nil, requiredPorts),
				"firewall_mode":      srv.EffectiveFirewallMode(),
				"firewall_auto_sync": srv.FirewallAutoSync,
				"agent_unsupported":  true,
				"warnings":           []string{"该节点的 Agent 版本过旧，暂不支持防火墙管理，请先升级 Agent"},
			})
			return
		}
		a.writeFirewallCommandError(c, err)
		return
	}

	var snapshot protocol.FirewallSnapshot
	if err := json.Unmarshal(res.Data, &snapshot); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "解析节点防火墙状态失败"})
		return
	}
	normalizeFirewallSnapshot(&snapshot)
	if err := persistFirewallSummary(a.db, id, &snapshot.Summary); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存节点防火墙摘要失败: " + err.Error()})
		return
	}

	diagnostics := diagnoseFirewallPorts(&snapshot, requiredPorts)
	warnings := buildFirewallWarnings(&snapshot, diagnostics)

	c.JSON(http.StatusOK, gin.H{
		"snapshot":           snapshot,
		"required_ports":     requiredPorts,
		"port_diagnostics":   diagnostics,
		"firewall_mode":      srv.EffectiveFirewallMode(),
		"firewall_auto_sync": srv.FirewallAutoSync,
		"agent_unsupported":  false,
		"warnings":           warnings,
	})
}

// updateServerFirewallSettings updates panel-side firewall_mode and
// firewall_auto_sync while blocking managed/auto-sync activation in conflict state.
func (a *App) updateServerFirewallSettings(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	var req firewallSettingsReq
	if !bindJSON(c, &req) {
		return
	}
	if req.FirewallMode == nil && req.FirewallAutoSync == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请至少提供 firewall_mode 或 firewall_auto_sync"})
		return
	}

	nextMode := srv.EffectiveFirewallMode()
	if req.FirewallMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.FirewallMode))
		if mode != model.FirewallModeObserve && mode != model.FirewallModeManaged {
			c.JSON(http.StatusBadRequest, gin.H{"error": "firewall_mode 仅支持 observe 或 managed"})
			return
		}
		nextMode = mode
	}

	nextAutoSync := srv.FirewallAutoSync
	if req.FirewallAutoSync != nil {
		nextAutoSync = *req.FirewallAutoSync
	} else if nextMode == model.FirewallModeObserve {
		nextAutoSync = false
	}

	if srv.FirewallState == string(protocol.FirewallStateConflict) &&
		(nextMode == model.FirewallModeManaged || nextAutoSync) {
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点存在多个冲突的防火墙后端，禁止开启托管或自动同步，请先停用冲突防火墙后刷新",
			"code":  "firewall_conflict",
		})
		return
	}

	if nextMode == model.FirewallModeObserve && req.FirewallAutoSync != nil && nextAutoSync {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅托管模式（managed）下允许开启端口自动同步"})
		return
	}

	if err := a.db.Model(&model.Server{}).Where("id = ?", id).Updates(map[string]any{
		"firewall_mode":      nextMode,
		"firewall_auto_sync": nextAutoSync,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":                 true,
		"firewall_mode":      nextMode,
		"firewall_auto_sync": nextAutoSync,
	})
}

func (a *App) createFirewallRule(c *gin.Context) {
	a.upsertFirewallRule(c, "")
}

func (a *App) updateFirewallRule(c *gin.Context) {
	ruleID := strings.TrimSpace(c.Param("ruleID"))
	if ruleID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ruleID required"})
		return
	}
	a.upsertFirewallRule(c, ruleID)
}

func (a *App) upsertFirewallRule(c *gin.Context, ruleID string) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	if !requireFirewallManaged(c, srv) {
		return
	}

	var req protocol.FirewallUpsertRuleCmd
	if !bindJSON(c, &req) {
		return
	}
	if ruleID != "" {
		req.RuleID = ruleID
	} else {
		req.RuleID = ""
	}
	if err := validateFirewallRuleSpec(&req.Spec); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	a.sendFirewallMutation(c, srv, protocol.CmdFirewallUpsertRule, req, firewallMutateTimeout)
}

func (a *App) deleteFirewallRule(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	ruleID := strings.TrimSpace(c.Param("ruleID"))
	if ruleID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ruleID required"})
		return
	}

	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	if !requireFirewallManaged(c, srv) {
		return
	}

	var req firewallDeleteRuleReq
	if !bindOptionalJSON(c, &req) {
		return
	}
	if req.ExpectedHash == "" {
		req.ExpectedHash = strings.TrimSpace(c.Query("expected_hash"))
	}
	if !req.HighRiskConfirmed && strings.EqualFold(strings.TrimSpace(c.Query("high_risk_confirmed")), "true") {
		req.HighRiskConfirmed = true
	}

	cmd := protocol.FirewallDeleteRuleCmd{
		RuleID:            ruleID,
		ExpectedHash:      strings.TrimSpace(req.ExpectedHash),
		HighRiskConfirmed: req.HighRiskConfirmed,
	}
	a.sendFirewallMutation(c, srv, protocol.CmdFirewallDeleteRule, cmd, firewallMutateTimeout)
}

func (a *App) syncFirewallPorts(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	if !requireFirewallManaged(c, srv) {
		return
	}

	var req firewallSyncPortsReq
	if !bindOptionalJSON(c, &req) {
		return
	}
	ports, err := deriveServerFirewallPorts(a.db, srv)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "推导节点所需端口失败: " + err.Error()})
		return
	}
	if len(req.Ports) > 0 {
		validated, err := validateFirewallPortSpecs(req.Ports)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		ports = mergeFirewallPortSpecs(ports, validated)
	}

	cmd := protocol.FirewallSyncPortsCmd{
		Ports:        ports,
		ExpectedHash: strings.TrimSpace(req.ExpectedHash),
	}
	a.sendFirewallMutation(c, srv, protocol.CmdFirewallSyncPorts, cmd, firewallMutateTimeout)
}

func (a *App) setFirewallState(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	if srv.FirewallState == string(protocol.FirewallStateConflict) {
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点存在多个冲突的防火墙后端，禁止修改防火墙状态，请先通过 SSH 停用其中之一后刷新",
			"code":  "firewall_conflict",
		})
		return
	}

	var req protocol.FirewallSetStateCmd
	if !bindJSON(c, &req) {
		return
	}

	// Ordinary state changes require managed mode; however, safe-enabling an
	// inactive firewall is allowed directly so admins can bring up protection
	// without an extra mode-switch round trip.
	allowInactiveEnable := srv.FirewallState == string(protocol.FirewallStateInactive) &&
		req.Enabled != nil && *req.Enabled
	if srv.EffectiveFirewallMode() != model.FirewallModeManaged && !allowInactiveEnable {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "当前处于只读观察模式，请先切换为面板托管模式",
			"code":  "mode_observe",
		})
		return
	}

	policy := strings.ToLower(strings.TrimSpace(req.DefaultInboundPolicy))
	if policy != "" && policy != "allow" && policy != "deny" && policy != "reject" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "default_inbound_policy 仅支持 allow、deny 或 reject"})
		return
	}
	if req.Enabled == nil && policy == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请指定启停状态或默认入站策略"})
		return
	}
	req.DefaultInboundPolicy = policy
	req.ExpectedHash = strings.TrimSpace(req.ExpectedHash)

	if req.AllowPorts != nil {
		validated, err := validateFirewallPortSpecs(req.AllowPorts)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		req.AllowPorts = validated
	} else if req.Enabled != nil && *req.Enabled {
		derived, err := deriveServerFirewallPorts(a.db, srv)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "推导节点所需端口失败: " + err.Error()})
			return
		}
		req.AllowPorts = derived
	}

	a.sendFirewallMutation(c, srv, protocol.CmdFirewallSetState, req, firewallStateTimeout)
}

func (a *App) installFirewall(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	switch srv.FirewallState {
	case string(protocol.FirewallStateConflict):
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点存在多个冲突的防火墙后端，无法安装新防火墙",
			"code":  "firewall_conflict",
		})
		return
	case string(protocol.FirewallStateActive):
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点主机防火墙已处于启用状态，无需重复安装",
			"code":  "firewall_already_active",
		})
		return
	}

	var req protocol.FirewallInstallCmd
	if !bindJSON(c, &req) {
		return
	}
	backend := strings.ToLower(strings.TrimSpace(req.Backend))
	switch protocol.FirewallBackend(backend) {
	case protocol.FirewallBackendUFW, protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持安装 ufw、firewalld 或 nftables"})
		return
	}
	req.Backend = backend

	if req.AllowPorts != nil {
		validated, err := validateFirewallPortSpecs(req.AllowPorts)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		req.AllowPorts = validated
	} else if req.Enable {
		derived, err := deriveServerFirewallPorts(a.db, srv)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "推导节点所需端口失败: " + err.Error()})
			return
		}
		req.AllowPorts = derived
	}

	a.sendFirewallMutation(c, srv, protocol.CmdFirewallInstall, req, firewallInstallTimeout)
}

func (a *App) confirmFirewallTransaction(c *gin.Context) {
	a.handleFirewallTransaction(c, protocol.CmdFirewallConfirm)
}

func (a *App) rollbackFirewallTransaction(c *gin.Context) {
	a.handleFirewallTransaction(c, protocol.CmdFirewallRollback)
}

func (a *App) handleFirewallTransaction(c *gin.Context, cmdType protocol.MessageType) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	unlockOperation := a.lockServerOperation(id)
	defer unlockOperation()

	srv, found := a.loadServerOr404(c, id)
	if !found {
		return
	}
	var req protocol.FirewallTransactionCmd
	if !bindJSON(c, &req) {
		return
	}
	req.TransactionID = strings.TrimSpace(req.TransactionID)
	if req.TransactionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "transaction_id required"})
		return
	}
	a.sendFirewallMutation(c, srv, cmdType, req, firewallMutateTimeout)
}

func (a *App) loadServerOr404(c *gin.Context, id uint) (*model.Server, bool) {
	var srv model.Server
	if err := a.db.First(&srv, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "server not found"})
			return nil, false
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, false
	}
	return &srv, true
}

func requireFirewallManaged(c *gin.Context, srv *model.Server) bool {
	if srv.FirewallState == string(protocol.FirewallStateConflict) {
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点存在多个冲突的防火墙后端，禁止修改规则，请先停用其中之一后刷新",
			"code":  "firewall_conflict",
		})
		return false
	}
	if srv.EffectiveFirewallMode() != model.FirewallModeManaged {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "当前处于只读观察模式，请先切换为面板托管模式",
			"code":  "mode_observe",
		})
		return false
	}
	return true
}

func (a *App) sendFirewallMutation(c *gin.Context, srv *model.Server, cmdType protocol.MessageType, payload any, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()

	res, err := a.hub.SendCommand(ctx, srv.ID, cmdType, payload)
	if err != nil {
		a.writeFirewallCommandError(c, err)
		return
	}

	var result protocol.FirewallMutationResult
	if err := json.Unmarshal(res.Data, &result); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "解析防火墙操作结果失败"})
		return
	}
	normalizeFirewallSnapshot(&result.Snapshot)
	if result.Warnings == nil {
		result.Warnings = []string{}
	}

	if err := persistFirewallSummary(a.db, srv.ID, &result.Snapshot.Summary); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存节点防火墙摘要失败: " + err.Error()})
		return
	}

	requiredPorts, err := deriveServerFirewallPorts(a.db, srv)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "推导节点所需端口失败: " + err.Error()})
		return
	}
	diagnostics := diagnoseFirewallPorts(&result.Snapshot, requiredPorts)

	c.JSON(http.StatusOK, gin.H{
		"snapshot":           result.Snapshot,
		"pending_confirm":    result.PendingConfirm,
		"transaction_id":     result.TransactionID,
		"rollback_seconds":   result.RollbackSeconds,
		"expires_at":         result.ExpiresAt,
		"warnings":           result.Warnings,
		"port_diagnostics":   diagnostics,
		"required_ports":     requiredPorts,
		"firewall_mode":      srv.EffectiveFirewallMode(),
		"firewall_auto_sync": srv.FirewallAutoSync,
	})
}

func (a *App) writeFirewallCommandError(c *gin.Context, err error) {
	if errors.Is(err, ErrAgentOffline) {
		c.JSON(http.StatusConflict, gin.H{
			"error": "节点离线，无法执行防火墙操作",
			"code":  "agent_offline",
		})
		return
	}
	if isUnknownCommandError(err) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "该节点的 Agent 版本过旧，暂不支持防火墙管理，请先升级 Agent",
			"code":  "agent_unsupported",
		})
		return
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		c.JSON(http.StatusGatewayTimeout, gin.H{
			"error": "等待节点响应超时，请刷新确认当前防火墙状态",
			"code":  "timeout",
		})
		return
	}

	msg := strings.TrimSpace(err.Error())
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "high_risk") ||
		strings.Contains(lower, "high risk") ||
		strings.Contains(lower, "high-risk") ||
		strings.Contains(lower, "confirmation required") ||
		strings.Contains(lower, "protected ssh") ||
		strings.Contains(msg, "高危"):
		c.JSON(http.StatusConflict, gin.H{
			"error":              msg,
			"code":               "high_risk_required",
			"high_risk_required": true,
		})
	case strings.Contains(lower, "ruleset changed") ||
		strings.Contains(lower, "expected_hash") ||
		strings.Contains(lower, "hash mismatch") ||
		strings.Contains(lower, "version conflict") ||
		strings.Contains(msg, "规则集已变化") ||
		strings.Contains(msg, "哈希"):
		c.JSON(http.StatusConflict, gin.H{
			"error": msg,
			"code":  "ruleset_changed",
		})
	case strings.Contains(lower, "conflict"):
		c.JSON(http.StatusConflict, gin.H{
			"error": msg,
			"code":  "firewall_conflict",
		})
	case strings.Contains(lower, "not found") || strings.Contains(msg, "不存在"):
		c.JSON(http.StatusNotFound, gin.H{
			"error": msg,
			"code":  "rule_not_found",
		})
	case strings.Contains(lower, "invalid") ||
		strings.Contains(lower, "unsupported") ||
		strings.Contains(lower, "required") ||
		strings.Contains(msg, "无效") ||
		strings.Contains(msg, "不支持"):
		c.JSON(http.StatusBadRequest, gin.H{
			"error": msg,
			"code":  "invalid_request",
		})
	default:
		c.JSON(http.StatusBadGateway, gin.H{"error": msg})
	}
}

func isUnknownCommandError(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unknown command")
}

func normalizeFirewallSnapshot(s *protocol.FirewallSnapshot) {
	if s == nil {
		return
	}
	if s.Rules == nil {
		s.Rules = []protocol.FirewallRule{}
	}
	if s.Summary.InstalledBackends == nil {
		s.Summary.InstalledBackends = []protocol.FirewallBackend{}
	}
	if s.Summary.ConflictBackends == nil {
		s.Summary.ConflictBackends = []protocol.FirewallBackend{}
	}
	if s.Summary.InstallOptions == nil {
		s.Summary.InstallOptions = []protocol.FirewallBackend{}
	}
	if s.Summary.ProtectedSSHPorts == nil {
		s.Summary.ProtectedSSHPorts = []int{}
	}
}

// firewallSummaryUpdates builds the DB column updates for a server's cached
// firewall summary from a protocol.FirewallSummary.
func firewallSummaryUpdates(summary *protocol.FirewallSummary) map[string]any {
	if summary == nil {
		return nil
	}
	conflict := strings.TrimSpace(summary.ConflictReason)
	if conflict == "" && len(summary.ConflictBackends) > 0 {
		names := make([]string, 0, len(summary.ConflictBackends))
		for _, b := range summary.ConflictBackends {
			if b != "" {
				names = append(names, string(b))
			}
		}
		conflict = strings.Join(names, ", ")
	}
	return map[string]any{
		"firewall_state":    trimRunes(string(summary.State), 16),
		"firewall_backend":  trimRunes(string(summary.Backend), 16),
		"firewall_active":   summary.Active,
		"firewall_conflict": trimRunes(conflict, 255),
	}
}

func persistFirewallSummary(db *gorm.DB, serverID uint, summary *protocol.FirewallSummary) error {
	if db == nil || summary == nil {
		return nil
	}
	updates := firewallSummaryUpdates(summary)
	if len(updates) == 0 {
		return nil
	}
	return db.Model(&model.Server{}).Where("id = ?", serverID).Updates(updates).Error
}

// deriveServerFirewallPorts computes the deduplicated, sorted list of service
// ports required by a server's enabled inbounds and port forwards (or raw JSON).
func deriveServerFirewallPorts(db *gorm.DB, srv *model.Server) ([]protocol.FirewallPortSpec, error) {
	if srv == nil {
		return []protocol.FirewallPortSpec{}, nil
	}

	var rawSpecs []protocol.FirewallPortSpec
	if srv.EffectiveConfigMode() == model.ConfigModeRaw {
		var doc struct {
			Inbounds []struct {
				Type       string `json:"type"`
				Tag        string `json:"tag"`
				Listen     string `json:"listen"`
				ListenPort int    `json:"listen_port"`
				Network    string `json:"network"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(srv.RawConfig, &doc); err != nil {
			return nil, fmt.Errorf("parse raw_config: %w", err)
		}
		for _, ib := range doc.Inbounds {
			if ib.ListenPort < 1 || ib.ListenPort > 65535 || isLoopbackListen(ib.Listen) {
				continue
			}
			sourceType := "inbound"
			var protos []string
			if strings.EqualFold(strings.TrimSpace(ib.Type), "direct") {
				sourceType = "forward"
				protos = forwardFirewallProtocols(ib.Network)
			} else {
				protos = inboundFirewallProtocols(ib.Type)
			}
			for _, proto := range protos {
				rawSpecs = append(rawSpecs, protocol.FirewallPortSpec{
					Port:       ib.ListenPort,
					Protocol:   proto,
					Tag:        strings.TrimSpace(ib.Tag),
					SourceType: sourceType,
				})
			}
		}
		return mergeFirewallPortSpecs(nil, rawSpecs), nil
	}

	var inbounds []model.Inbound
	if err := db.Where("server_id = ? AND enabled = ?", srv.ID, true).Order("id").Find(&inbounds).Error; err != nil {
		return nil, err
	}
	for _, ib := range inbounds {
		if ib.ListenPort < 1 || ib.ListenPort > 65535 {
			continue
		}
		for _, proto := range inboundFirewallProtocols(string(ib.Type)) {
			rawSpecs = append(rawSpecs, protocol.FirewallPortSpec{
				Port:       ib.ListenPort,
				Protocol:   proto,
				Tag:        strings.TrimSpace(ib.Tag),
				SourceType: "inbound",
			})
		}
	}

	var forwards []model.PortForward
	if err := db.Where("server_id = ? AND enabled = ?", srv.ID, true).Order("id").Find(&forwards).Error; err != nil {
		return nil, err
	}
	for _, fwd := range forwards {
		if fwd.ListenPort < 1 || fwd.ListenPort > 65535 {
			continue
		}
		for _, proto := range forwardFirewallProtocols(fwd.Network) {
			rawSpecs = append(rawSpecs, protocol.FirewallPortSpec{
				Port:       fwd.ListenPort,
				Protocol:   proto,
				Tag:        strings.TrimSpace(fwd.Tag),
				SourceType: "forward",
			})
		}
	}

	return mergeFirewallPortSpecs(nil, rawSpecs), nil
}

func isLoopbackListen(listen string) bool {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(trimmed)
	return err == nil && addr.Unmap().IsLoopback()
}

func inboundFirewallProtocols(inboundType string) []string {
	switch strings.ToLower(strings.TrimSpace(inboundType)) {
	case string(model.InboundHysteria2), string(model.InboundHysteria), string(model.InboundTUIC):
		return []string{"udp"}
	case string(model.InboundShadowsocks), string(model.InboundSocks), "mixed":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func forwardFirewallProtocols(network string) []string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}

func mergeFirewallPortSpecs(base, extra []protocol.FirewallPortSpec) []protocol.FirewallPortSpec {
	type portKey struct {
		port  int
		proto string
	}
	seen := make(map[portKey]int, len(base)+len(extra))
	out := make([]protocol.FirewallPortSpec, 0, len(base)+len(extra))

	appendSpec := func(spec protocol.FirewallPortSpec) {
		proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
		if spec.Port < 1 || spec.Port > 65535 || (proto != "tcp" && proto != "udp") {
			return
		}
		spec.Protocol = proto
		k := portKey{port: spec.Port, proto: proto}
		if idx, exists := seen[k]; exists {
			if out[idx].Tag == "" && spec.Tag != "" {
				out[idx].Tag = spec.Tag
			}
			if out[idx].SourceType == "" && spec.SourceType != "" {
				out[idx].SourceType = spec.SourceType
			}
			return
		}
		seen[k] = len(out)
		out = append(out, spec)
	}

	for _, s := range base {
		appendSpec(s)
	}
	for _, s := range extra {
		appendSpec(s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

func validateFirewallPortSpecs(specs []protocol.FirewallPortSpec) ([]protocol.FirewallPortSpec, error) {
	out := make([]protocol.FirewallPortSpec, 0, len(specs))
	for _, s := range specs {
		if s.Port < 1 || s.Port > 65535 {
			return nil, fmt.Errorf("无效端口号: %d", s.Port)
		}
		proto := strings.ToLower(strings.TrimSpace(s.Protocol))
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("端口 %d 协议 %q 无效，仅支持 tcp 或 udp", s.Port, s.Protocol)
		}
		if err := validateFirewallComment(s.Tag); err != nil {
			return nil, fmt.Errorf("端口 %d 标签无效: %w", s.Port, err)
		}
		out = append(out, protocol.FirewallPortSpec{
			Port:       s.Port,
			Protocol:   proto,
			Tag:        strings.TrimSpace(s.Tag),
			SourceType: strings.TrimSpace(s.SourceType),
		})
	}
	return mergeFirewallPortSpecs(nil, out), nil
}

func validateFirewallRuleSpec(spec *protocol.FirewallRuleSpec) error {
	if spec == nil {
		return fmt.Errorf("rule spec required")
	}
	spec.Direction = protocol.FirewallDirection(strings.ToLower(strings.TrimSpace(string(spec.Direction))))
	switch spec.Direction {
	case protocol.FirewallDirectionIn, protocol.FirewallDirectionOut, protocol.FirewallDirectionForward:
	default:
		return fmt.Errorf("无效方向 %q，仅支持 in、out 或 forward", spec.Direction)
	}

	spec.Action = protocol.FirewallAction(strings.ToLower(strings.TrimSpace(string(spec.Action))))
	switch spec.Action {
	case protocol.FirewallActionAllow, protocol.FirewallActionDeny, protocol.FirewallActionReject:
	default:
		return fmt.Errorf("无效动作 %q，仅支持 allow、deny 或 reject", spec.Action)
	}

	spec.Protocol = protocol.FirewallProtocol(strings.ToLower(strings.TrimSpace(string(spec.Protocol))))
	switch spec.Protocol {
	case protocol.FirewallProtocolTCP, protocol.FirewallProtocolUDP, protocol.FirewallProtocolAny, protocol.FirewallProtocolICMP:
	default:
		return fmt.Errorf("无效协议 %q，仅支持 tcp、udp、any 或 icmp", spec.Protocol)
	}

	spec.Source = strings.TrimSpace(spec.Source)
	if strings.EqualFold(spec.Source, "any") {
		spec.Source = ""
	}
	var sourceIsV4, sourceIsV6 bool
	if spec.Source != "" {
		if strings.ContainsAny(spec.Source, " \t\r\n;|&$`'\"\\") {
			return fmt.Errorf("来源地址包含非法字符")
		}
		if prefix, err := netip.ParsePrefix(spec.Source); err == nil {
			if prefix.Addr().Zone() != "" {
				return fmt.Errorf("来源 CIDR 不支持网络区域标识")
			}
			sourceIsV4 = prefix.Addr().Is4()
			sourceIsV6 = prefix.Addr().Is6()
			spec.Source = prefix.Masked().String()
		} else if addr, err := netip.ParseAddr(spec.Source); err == nil {
			if addr.Zone() != "" {
				return fmt.Errorf("来源 IP 不支持网络区域标识")
			}
			unmapped := addr.Unmap()
			sourceIsV4 = unmapped.Is4()
			sourceIsV6 = unmapped.Is6()
			spec.Source = unmapped.String()
		} else {
			return fmt.Errorf("来源 CIDR/IP 格式无效: %q", spec.Source)
		}
	}

	spec.Family = strings.ToLower(strings.TrimSpace(spec.Family))
	switch spec.Family {
	case "", "ipv4", "ipv6":
	default:
		return fmt.Errorf("无效地址族 %q，仅支持 ipv4 或 ipv6", spec.Family)
	}
	if spec.Family == "ipv4" && sourceIsV6 {
		return fmt.Errorf("IPv4 规则不能使用 IPv6 来源地址")
	}
	if spec.Family == "ipv6" && sourceIsV4 {
		return fmt.Errorf("IPv6 规则不能使用 IPv4 来源地址")
	}

	spec.Port = strings.TrimSpace(spec.Port)
	if spec.Protocol == protocol.FirewallProtocolICMP {
		if spec.Port != "" {
			return fmt.Errorf("ICMP 协议不支持指定端口")
		}
	} else if spec.Port == "" {
		if (spec.Protocol == protocol.FirewallProtocolTCP || spec.Protocol == protocol.FirewallProtocolUDP) && spec.Source == "" {
			return fmt.Errorf("%s 协议规则必须指定端口或来源 CIDR", spec.Protocol)
		}
	} else {
		normalizedPort, err := validateAndNormalizePortSpec(spec.Port)
		if err != nil {
			return err
		}
		spec.Port = normalizedPort
	}

	if err := validateFirewallComment(spec.Comment); err != nil {
		return err
	}
	spec.Comment = strings.TrimSpace(spec.Comment)
	return nil
}

func validateAndNormalizePortSpec(raw string) (string, error) {
	if strings.ContainsAny(raw, " \t\r\n;|&$`'\"\\/") {
		return "", fmt.Errorf("端口 %q 包含非法字符", raw)
	}
	sep := ""
	if strings.Contains(raw, ":") {
		sep = ":"
	} else if strings.Contains(raw, "-") {
		sep = "-"
	}
	if sep == "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("端口号 %q 必须在 1-65535 之间", raw)
		}
		return strconv.Itoa(port), nil
	}
	parts := strings.Split(raw, sep)
	if len(parts) != 2 {
		return "", fmt.Errorf("端口范围 %q 格式无效，应为 start:end", raw)
	}
	start, err1 := strconv.Atoi(parts[0])
	end, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
		return "", fmt.Errorf("端口范围 %q 无效，需满足 1 <= start < end <= 65535", raw)
	}
	return fmt.Sprintf("%d:%d", start, end), nil
}

func validateFirewallComment(comment string) error {
	trimmed := strings.TrimSpace(comment)
	if len([]rune(trimmed)) > 128 {
		return fmt.Errorf("备注长度不能超过 128 个字符")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return fmt.Errorf("备注不能包含控制字符")
		}
	}
	if strings.ContainsAny(trimmed, ";|&$`\\") {
		return fmt.Errorf("备注包含不允许的特殊字符")
	}
	return nil
}

func diagnoseFirewallPorts(snapshot *protocol.FirewallSnapshot, required []protocol.FirewallPortSpec) []FirewallPortDiagnostic {
	diagnostics := make([]FirewallPortDiagnostic, 0, len(required))
	for _, req := range required {
		diag := FirewallPortDiagnostic{
			Port:       req.Port,
			Protocol:   req.Protocol,
			Tag:        req.Tag,
			SourceType: req.SourceType,
		}
		switch {
		case snapshot == nil:
			diag.Status = "unknown"
			diag.Reason = "Agent 版本过旧或未上报快照，无法检测端口放行状态"
		case snapshot.Summary.State == protocol.FirewallStateConflict:
			diag.Status = "unknown"
			diag.Reason = "检测到多个冲突的防火墙后端，无法可靠判定放行状态"
		case snapshot.Summary.State == protocol.FirewallStateNone:
			diag.Status = "inactive"
			diag.Reason = "未检测到主机防火墙"
		case snapshot.Summary.State == protocol.FirewallStateInactive || !snapshot.Summary.Active:
			diag.Status = "inactive"
			diag.Reason = "主机防火墙未启用，端口当前未受拦截"
		default:
			status, ruleID, reason := evaluatePortAgainstSnapshot(snapshot, req)
			diag.Status = status
			diag.RuleID = ruleID
			diag.Reason = reason
		}
		diagnostics = append(diagnostics, diag)
	}
	return diagnostics
}

func evaluatePortAgainstSnapshot(snapshot *protocol.FirewallSnapshot, req protocol.FirewallPortSpec) (status, ruleID, reason string) {
	restrictedAllow := false
	for _, rule := range snapshot.Rules {
		if rule.Direction != "" && rule.Direction != protocol.FirewallDirectionIn {
			continue
		}
		if rule.Protocol == protocol.FirewallProtocolICMP {
			continue
		}
		if rule.Protocol != protocol.FirewallProtocolAny &&
			!strings.EqualFold(string(rule.Protocol), req.Protocol) {
			continue
		}
		if !firewallRuleMatchesPort(rule.Port, req.Port) {
			continue
		}
		if isAnyFirewallSource(rule.Source) {
			switch rule.Action {
			case protocol.FirewallActionAllow:
				return "allowed", rule.ID, "已由防火墙规则放行"
			case protocol.FirewallActionDeny, protocol.FirewallActionReject:
				return "blocked", rule.ID, "被防火墙规则拦截"
			}
		} else if rule.Action == protocol.FirewallActionAllow {
			restrictedAllow = true
		}
	}

	switch strings.ToLower(strings.TrimSpace(snapshot.Summary.DefaultInboundPolicy)) {
	case "allow", "accept":
		return "allowed", "", "默认入站策略允许"
	case "deny", "drop", "reject":
		if restrictedAllow {
			return "blocked", "", "仅对特定来源 IP 放行，默认入站策略拦截公网访问"
		}
		return "blocked", "", "默认入站策略拒绝且未配置放行规则"
	default:
		return "unknown", "", "未匹配到放行规则且默认入站策略未知"
	}
}

func firewallRuleMatchesPort(rulePort string, targetPort int) bool {
	trimmed := strings.TrimSpace(rulePort)
	if trimmed == "" || strings.EqualFold(trimmed, "any") {
		return true
	}
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if slash := strings.IndexByte(tok, '/'); slash >= 0 {
			tok = strings.TrimSpace(tok[:slash])
		}
		sep := ""
		if strings.Contains(tok, ":") {
			sep = ":"
		} else if strings.Contains(tok, "-") {
			sep = "-"
		}
		if sep == "" {
			if p, err := strconv.Atoi(tok); err == nil && p == targetPort {
				return true
			}
			continue
		}
		bounds := strings.SplitN(tok, sep, 2)
		if len(bounds) != 2 {
			continue
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
		if err1 == nil && err2 == nil && start <= targetPort && targetPort <= end {
			return true
		}
	}
	return false
}

func isAnyFirewallSource(source string) bool {
	s := strings.ToLower(strings.TrimSpace(source))
	return s == "" || s == "any" || s == "anywhere" || s == "anywhere (v6)" || s == "0.0.0.0/0" || s == "::/0"
}

func buildFirewallWarnings(snapshot *protocol.FirewallSnapshot, diagnostics []FirewallPortDiagnostic) []string {
	warnings := []string{}
	if snapshot == nil {
		return warnings
	}
	if snapshot.Summary.State == protocol.FirewallStateConflict {
		if snapshot.Summary.ConflictReason != "" {
			warnings = append(warnings, snapshot.Summary.ConflictReason)
		} else {
			warnings = append(warnings, "检测到多个冲突的防火墙后端，已禁用所有写入操作")
		}
	}
	if snapshot.Summary.PendingTransactionID != "" {
		warnings = append(warnings, "存在待确认的防火墙变更事务，请在倒计时结束前确认保留，否则将自动回滚")
	}
	blockedCount := 0
	for _, d := range diagnostics {
		if d.Status == "blocked" {
			blockedCount++
		}
	}
	if blockedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("检测到 %d 个节点业务端口当前被防火墙拦截", blockedCount))
	}
	return warnings
}
