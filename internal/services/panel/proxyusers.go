package panel

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/singbox"
)

func proxyIdentity(user *model.User, inboundID uint) singbox.ProxyUser {
	seed := user.ProxyToken
	if seed == "" {
		// Rows are backfilled by schema migration 3. This fallback keeps tests and
		// manually-created rows deterministic without coupling proxy credentials
		// to the login password.
		seed = user.SubToken
	}
	identity := user.Email
	if identity == "" {
		identity = fmt.Sprintf("u%d", user.ID)
	}
	uuidSum := sha256.Sum256([]byte(fmt.Sprintf("uuid:%s:%d", seed, inboundID)))
	uuidBytes := uuidSum[:16]
	uuidBytes[6] = (uuidBytes[6] & 0x0f) | 0x40
	uuidBytes[8] = (uuidBytes[8] & 0x3f) | 0x80
	passwordSum := sha256.Sum256([]byte(fmt.Sprintf("password:%s:%d", seed, inboundID)))
	return singbox.ProxyUser{
		Name:     identity,
		Username: identity,
		UUID: fmt.Sprintf("%x-%x-%x-%x-%x",
			uuidBytes[0:4], uuidBytes[4:6], uuidBytes[6:8], uuidBytes[8:10], uuidBytes[10:16]),
		Password: base64.RawURLEncoding.EncodeToString(passwordSum[:18]),
	}
}

func proxyUsersForInbound(db *gorm.DB, inbound *model.Inbound, settings singbox.InboundSettings) ([]singbox.ProxyUser, error) {
	if !settings.UseMultiUser(string(inbound.Type)) {
		return nil, nil
	}
	access, err := loadProxyAccess(db, []uint{inbound.ID})
	if err != nil {
		return nil, err
	}
	return access.forInbound(db, inbound)
}

// proxyAccess lives for one build only. Authorization inputs are shared;
// credentials and traffic identity ownership remain inbound-specific.
type proxyAccess struct {
	users    []model.User
	forwards map[uint]map[uint]bool
}

func loadProxyAccess(db *gorm.DB, inboundIDs []uint) (*proxyAccess, error) {
	access := &proxyAccess{forwards: make(map[uint]map[uint]bool)}
	if len(inboundIDs) == 0 {
		return access, nil
	}
	var forwards []model.PortForward
	if err := db.Select("id", "target_inbound_id").
		Where("target_type = ? AND target_inbound_id IN ? AND enabled = ?", model.ForwardTargetInbound, inboundIDs, true).
		Find(&forwards).Error; err != nil {
		return nil, err
	}
	for _, f := range forwards {
		if access.forwards[f.TargetInboundID] == nil {
			access.forwards[f.TargetInboundID] = make(map[uint]bool)
		}
		access.forwards[f.TargetInboundID][f.ID] = true
	}
	if err := db.Select("id", "email", "proxy_token", "sub_token", "expire_at", "server_ids", "inbound_ids", "inbound_ipv6_ids", "forward_ids").
		Where("enabled = ?", true).Order("id").Find(&access.users).Error; err != nil {
		return nil, err
	}
	return access, nil
}

func (a *proxyAccess) forInbound(db *gorm.DB, inbound *model.Inbound) ([]singbox.ProxyUser, error) {
	users := a.users
	forwardSet := a.forwards[inbound.ID]
	now := time.Now()
	identities := make([]singbox.ProxyUser, 0, len(users))
	trafficIdentities := make([]model.UserTrafficIdentity, 0, len(users))
	for i := range users {
		user := &users[i]
		if user.Expired(now) {
			continue
		}
		allowed := user.HasInbound(inbound.ServerID, inbound.ID)
		if !allowed && len(forwardSet) > 0 {
			for _, fid := range user.ForwardIDs {
				if forwardSet[fid] {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			continue
		}
		identity := proxyIdentity(user, inbound.ID)
		identity.Name = proxyTrafficName(user)
		identities = append(identities, identity)
		trafficIdentities = append(trafficIdentities, model.UserTrafficIdentity{
			ServerID: inbound.ServerID, InboundID: inbound.ID, Name: identity.Name,
			UserID: user.ID, UserKey: identity.Name,
		})
	}
	if err := rememberProxyTrafficIdentities(db, trafficIdentities); err != nil {
		return nil, fmt.Errorf("register proxy traffic identities: %w", err)
	}
	if len(identities) == 0 {
		// Several protocols interpret an omitted/empty users list as anonymous or
		// single-credential mode. Keep one unissued credential so revoking the last
		// real user never turns the listener into an open proxy. The Agent token is
		// a stable server-side secret and is never exposed in subscriptions.
		var server model.Server
		if err := db.Select("agent_token").First(&server, inbound.ServerID).Error; err != nil {
			return nil, err
		}
		if server.AgentToken == "" {
			return nil, fmt.Errorf("server %d has no agent token for multi-user lockout credential", inbound.ServerID)
		}
		lockout := proxyIdentity(&model.User{ProxyToken: "lockout:" + server.AgentToken}, inbound.ID)
		lockout.Name = lockoutProxyUserName
		lockout.Username = lockout.Name
		identities = append(identities, lockout)
	}
	return identities, nil
}

func mergeServerIDs(groups ...[]uint) []uint {
	seen := make(map[uint]bool)
	var ids []uint
	for _, group := range groups {
		for _, id := range group {
			if id == 0 || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// userProvisionedServerIDs returns every server holding proxy credentials for
// the given users: direct ServerIDs plus the target servers of any enabled
// inbound-targeting PortForwards in ForwardIDs.
func userProvisionedServerIDs(db *gorm.DB, users ...*model.User) ([]uint, error) {
	var serverIDs []uint
	var forwardIDs []uint
	for _, user := range users {
		if user == nil {
			continue
		}
		serverIDs = append(serverIDs, user.ServerIDs...)
		forwardIDs = append(forwardIDs, user.ForwardIDs...)
	}
	forwardIDs = normalizedIDs(forwardIDs)
	if len(forwardIDs) == 0 {
		return mergeServerIDs(serverIDs), nil
	}
	var forwards []model.PortForward
	if err := db.Select("target_inbound_id").
		Where("id IN ? AND target_type = ? AND target_inbound_id > 0 AND enabled = ?", forwardIDs, model.ForwardTargetInbound, true).
		Find(&forwards).Error; err != nil {
		return nil, err
	}
	targetInboundIDs := make([]uint, 0, len(forwards))
	for _, f := range forwards {
		if f.TargetInboundID > 0 {
			targetInboundIDs = append(targetInboundIDs, f.TargetInboundID)
		}
	}
	targetInboundIDs = normalizedIDs(targetInboundIDs)
	if len(targetInboundIDs) > 0 {
		var inboundServerIDs []uint
		if err := db.Model(&model.Inbound{}).Where("id IN ?", targetInboundIDs).Pluck("server_id", &inboundServerIDs).Error; err != nil {
			return nil, err
		}
		serverIDs = append(serverIDs, inboundServerIDs...)
	}
	return mergeServerIDs(serverIDs), nil
}

// refreshUserProxyAccess schedules convergence for every affected managed
// node after a grant, enablement, expiry or deletion changes. The orchestrator
// coalesces repeated requests per server, so a burst of user edits cannot leave
// dozens of goroutines queued behind the same slow or offline Agent.
func (a *App) refreshUserProxyAccess(serverIDs ...[]uint) {
	ids := mergeServerIDs(serverIDs...)
	if len(ids) == 0 || a.orch == nil {
		return
	}
	for _, serverID := range ids {
		a.orch.PushConfigIfManaged(serverID)
	}
}
