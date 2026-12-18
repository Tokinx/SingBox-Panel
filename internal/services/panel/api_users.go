package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/singbox"
)

var (
	errInvalidServerAccess       = errors.New("服务器列表包含不存在的受管服务器")
	errInvalidInboundAccess      = errors.New("节点列表包含不存在的受管节点")
	errInvalidInboundIPv6Access  = errors.New("节点列表包含未启用有效 IPv6 入口的受管节点")
	errInvalidForwardAccess      = errors.New("节点列表包含不存在的转发节点")
	errInvalidCustomNodeAccess   = errors.New("节点列表包含不存在的自定义节点")
	errInvalidUserNodeOrder      = errors.New("节点排序必须包含每个已分配节点且不能重复")
	errInvalidUserNodeCustomName = errors.New("自定义节点名称不能超过 128 个字符，且不能包含换行或制表符")
)

const (
	userNodeTypeManaged     = "managed"
	userNodeTypeManagedIPv6 = "managed_ipv6"
	userNodeTypeForward     = "forward"
	userNodeTypeCustom      = "custom"
)

type userReq struct {
	Email          string `json:"email"`
	Password       string `json:"password"`
	ServerIDs      []uint `json:"server_ids"`
	InboundIDs     []uint `json:"inbound_ids"`      // empty + inbound_ipv6_ids empty = every inbound on those servers
	InboundIPv6IDs []uint `json:"inbound_ipv6_ids"` // separate IPv6 endpoints for selected inbounds
	ForwardIDs     []uint `json:"forward_ids"`      // inbound-targeting port forwards
	ExpireAt       *int64 `json:"expire_at"`        // unix seconds; 0/null = never
	Enabled        *bool  `json:"enabled"`
}

type userAccessReq struct {
	ServerIDs      *[]uint              `json:"server_ids"`
	InboundIDs     *[]uint              `json:"inbound_ids"`
	InboundIPv6IDs *[]uint              `json:"inbound_ipv6_ids"`
	ForwardIDs     *[]uint              `json:"forward_ids"`
	CustomNodeIDs  *[]uint              `json:"custom_node_ids"`
	NodeOrder      *[]userNodeOrderItem `json:"node_order"`
}

type userNodeOrderItem struct {
	NodeType   string `json:"node_type"`
	NodeID     uint   `json:"node_id"`
	CustomName string `json:"custom_name,omitempty"`
}

type userAccessResp struct {
	UserID         uint                `json:"user_id"`
	ServerIDs      []uint              `json:"server_ids"`
	ServerWide     bool                `json:"server_wide"`
	InboundIDs     []uint              `json:"inbound_ids"`
	InboundIPv6IDs []uint              `json:"inbound_ipv6_ids"`
	ForwardIDs     []uint              `json:"forward_ids"`
	CustomNodeIDs  []uint              `json:"custom_node_ids"`
	NodeOrder      []userNodeOrderItem `json:"node_order"`
}

type userSummary struct {
	model.User
	NodeCount      int      `json:"node_count"`
	ServerNames    []string `json:"server_names"`
	ExternalGroups []string `json:"external_groups"`
}

type userListItem struct {
	userSummary
	// Subscription activity in the last 24 hours.
	SubFetches24h int64 `json:"sub_fetches_24h"`
	SubIPs24h     int64 `json:"sub_ips_24h"`
	// Attributed traffic of the last 30 days (multi-user inbounds only).
	// Admin list only: it is never part of the User model, so normal users
	// cannot see it through /api/user/me.
	TrafficUpload30d   uint64 `json:"traffic_upload_30d"`
	TrafficDownload30d uint64 `json:"traffic_download_30d"`
}

func normalizedIDs(ids []uint) []uint {
	seen := make(map[uint]bool, len(ids))
	out := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id == 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func setID(ids []uint, id uint, present bool) []uint {
	out := make([]uint, 0, len(ids)+1)
	found := false
	for _, existing := range ids {
		if existing == id {
			found = true
			if !present {
				continue
			}
		}
		out = append(out, existing)
	}
	if present && !found {
		out = append(out, id)
	}
	return normalizedIDs(out)
}

func effectiveUserAccess(db *gorm.DB, user *model.User) (userAccessResp, error) {
	resp := userAccessResp{
		UserID: user.ID, ServerIDs: []uint{}, InboundIDs: []uint{}, InboundIPv6IDs: []uint{},
		ForwardIDs: []uint{}, CustomNodeIDs: []uint{}, NodeOrder: []userNodeOrderItem{},
	}
	if len(user.ServerIDs) > 0 {
		if err := db.Model(&model.Server{}).Where("id IN ?", user.ServerIDs).Pluck("id", &resp.ServerIDs).Error; err != nil {
			return resp, err
		}
		resp.ServerIDs = normalizedIDs(resp.ServerIDs)
	}
	resp.ServerWide = len(user.InboundIDs) == 0 && len(user.InboundIPv6IDs) == 0 && len(resp.ServerIDs) > 0
	if len(user.InboundIDs) > 0 {
		if err := db.Model(&model.Inbound{}).Where("id IN ?", user.InboundIDs).Pluck("id", &resp.InboundIDs).Error; err != nil {
			return resp, err
		}
		resp.InboundIDs = normalizedIDs(resp.InboundIDs)
	} else if resp.ServerWide {
		if err := db.Model(&model.Inbound{}).Where("server_id IN ?", resp.ServerIDs).Pluck("id", &resp.InboundIDs).Error; err != nil {
			return resp, err
		}
		resp.InboundIDs = normalizedIDs(resp.InboundIDs)
	}
	if len(user.InboundIPv6IDs) > 0 {
		if err := db.Model(&model.Inbound{}).Where("id IN ?", user.InboundIPv6IDs).Pluck("id", &resp.InboundIPv6IDs).Error; err != nil {
			return resp, err
		}
		resp.InboundIPv6IDs = normalizedIDs(resp.InboundIPv6IDs)
	}
	if len(user.ForwardIDs) > 0 {
		if err := db.Model(&model.PortForward{}).
			Where("id IN ? AND target_type = ? AND target_inbound_id > 0", user.ForwardIDs, model.ForwardTargetInbound).
			Pluck("id", &resp.ForwardIDs).Error; err != nil {
			return resp, err
		}
		resp.ForwardIDs = normalizedIDs(resp.ForwardIDs)
	}
	var nodes []model.CustomNode
	if err := visibleCustomNodes(db).Order("sort_order, id").Find(&nodes).Error; err != nil {
		return resp, err
	}
	for i := range nodes {
		if nodes[i].HasUser(user.ID) {
			resp.CustomNodeIDs = append(resp.CustomNodeIDs, nodes[i].ID)
		}
	}
	var err error
	resp.NodeOrder, err = orderedUserNodeOrderWithEndpoints(db, user.ID, resp.InboundIDs, resp.InboundIPv6IDs, resp.ForwardIDs, resp.CustomNodeIDs)
	if err != nil {
		return resp, err
	}
	return resp, nil
}

func userNodeSet(inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs []uint) map[string]bool {
	set := make(map[string]bool, len(inboundIDs)+len(inboundIPv6IDs)+len(forwardIDs)+len(customNodeIDs))
	for _, id := range inboundIDs {
		set[userNodeTypeManaged+":"+strconv.FormatUint(uint64(id), 10)] = true
	}
	for _, id := range inboundIPv6IDs {
		set[userNodeTypeManagedIPv6+":"+strconv.FormatUint(uint64(id), 10)] = true
	}
	for _, id := range forwardIDs {
		set[userNodeTypeForward+":"+strconv.FormatUint(uint64(id), 10)] = true
	}
	for _, id := range customNodeIDs {
		set[userNodeTypeCustom+":"+strconv.FormatUint(uint64(id), 10)] = true
	}
	return set
}

func userNodeKey(item userNodeOrderItem) string {
	return item.NodeType + ":" + strconv.FormatUint(uint64(item.NodeID), 10)
}

func canonicalUserNodeOrder(db *gorm.DB, inboundIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	return canonicalUserNodeOrderWithEndpoints(db, inboundIDs, nil, nil, customNodeIDs)
}

func canonicalUserNodeOrderWithForwards(db *gorm.DB, inboundIDs, forwardIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	return canonicalUserNodeOrderWithEndpoints(db, inboundIDs, nil, forwardIDs, customNodeIDs)
}

// canonicalUserNodeOrderWithEndpoints follows the same stable administrator/server
// order used by subscriptions (each server's direct primary and IPv6 endpoints
// followed by its forwarded nodes, then custom nodes).
func canonicalUserNodeOrderWithEndpoints(db *gorm.DB, inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	out := make([]userNodeOrderItem, 0, len(inboundIDs)+len(inboundIPv6IDs)+len(forwardIDs)+len(customNodeIDs))
	selectedPrimary := make(map[uint]bool, len(inboundIDs))
	for _, id := range inboundIDs {
		selectedPrimary[id] = true
	}
	selectedIPv6 := make(map[uint]bool, len(inboundIPv6IDs))
	for _, id := range inboundIPv6IDs {
		selectedIPv6[id] = true
	}
	unionInboundIDs := normalizedIDs(append(append([]uint(nil), inboundIDs...), inboundIPv6IDs...))
	selectedInbounds := make(map[uint]model.Inbound, len(unionInboundIDs))
	if len(unionInboundIDs) > 0 {
		var inbounds []model.Inbound
		if err := db.Where("id IN ?", unionInboundIDs).Find(&inbounds).Error; err != nil {
			return nil, err
		}
		for i := range inbounds {
			selectedInbounds[inbounds[i].ID] = inbounds[i]
		}
	}
	selectedForwards := make(map[uint]model.PortForward, len(forwardIDs))
	if len(forwardIDs) > 0 {
		var forwards []model.PortForward
		if err := db.Where("id IN ? AND target_type = ? AND target_inbound_id > 0", forwardIDs, model.ForwardTargetInbound).
			Find(&forwards).Error; err != nil {
			return nil, err
		}
		for i := range forwards {
			selectedForwards[forwards[i].ID] = forwards[i]
		}
	}
	serverIDs := make([]uint, 0, len(selectedInbounds)+len(selectedForwards))
	seenServers := make(map[uint]bool, len(selectedInbounds)+len(selectedForwards))
	for _, ib := range selectedInbounds {
		if !seenServers[ib.ServerID] {
			seenServers[ib.ServerID] = true
			serverIDs = append(serverIDs, ib.ServerID)
		}
	}
	for _, fwd := range selectedForwards {
		if !seenServers[fwd.ServerID] {
			seenServers[fwd.ServerID] = true
			serverIDs = append(serverIDs, fwd.ServerID)
		}
	}
	if len(serverIDs) > 0 {
		var servers []model.Server
		if err := db.Where("id IN ?", serverIDs).Order("id").Find(&servers).Error; err != nil {
			return nil, err
		}
		applyServerOrder(db, servers)
		for _, server := range servers {
			var serverInboundIDs []uint
			for id, ib := range selectedInbounds {
				if ib.ServerID == server.ID {
					serverInboundIDs = append(serverInboundIDs, id)
				}
			}
			sort.Slice(serverInboundIDs, func(i, j int) bool { return serverInboundIDs[i] < serverInboundIDs[j] })
			for _, id := range serverInboundIDs {
				if selectedPrimary[id] {
					out = append(out, userNodeOrderItem{NodeType: userNodeTypeManaged, NodeID: id})
				}
				if selectedIPv6[id] {
					out = append(out, userNodeOrderItem{NodeType: userNodeTypeManagedIPv6, NodeID: id})
				}
			}

			var serverForwardIDs []uint
			for id, fwd := range selectedForwards {
				if fwd.ServerID == server.ID {
					serverForwardIDs = append(serverForwardIDs, id)
				}
			}
			sort.Slice(serverForwardIDs, func(i, j int) bool { return serverForwardIDs[i] < serverForwardIDs[j] })
			for _, id := range serverForwardIDs {
				out = append(out, userNodeOrderItem{NodeType: userNodeTypeForward, NodeID: id})
			}
		}
	}
	// A stale server reference should not normally exist, but retain valid
	// nodes whose server row is missing rather than silently losing order.
	seen := make(map[string]bool, len(out))
	for _, item := range out {
		seen[userNodeKey(item)] = true
	}
	var remainingInbounds []uint
	for id := range selectedInbounds {
		hasUnseenPrimary := selectedPrimary[id] && !seen[userNodeTypeManaged+":"+strconv.FormatUint(uint64(id), 10)]
		hasUnseenIPv6 := selectedIPv6[id] && !seen[userNodeTypeManagedIPv6+":"+strconv.FormatUint(uint64(id), 10)]
		if hasUnseenPrimary || hasUnseenIPv6 {
			remainingInbounds = append(remainingInbounds, id)
		}
	}
	sort.Slice(remainingInbounds, func(i, j int) bool { return remainingInbounds[i] < remainingInbounds[j] })
	for _, id := range remainingInbounds {
		if selectedPrimary[id] && !seen[userNodeTypeManaged+":"+strconv.FormatUint(uint64(id), 10)] {
			out = append(out, userNodeOrderItem{NodeType: userNodeTypeManaged, NodeID: id})
		}
		if selectedIPv6[id] && !seen[userNodeTypeManagedIPv6+":"+strconv.FormatUint(uint64(id), 10)] {
			out = append(out, userNodeOrderItem{NodeType: userNodeTypeManagedIPv6, NodeID: id})
		}
	}
	var remainingForwards []uint
	for id := range selectedForwards {
		if !seen[userNodeTypeForward+":"+strconv.FormatUint(uint64(id), 10)] {
			remainingForwards = append(remainingForwards, id)
		}
	}
	sort.Slice(remainingForwards, func(i, j int) bool { return remainingForwards[i] < remainingForwards[j] })
	for _, id := range remainingForwards {
		out = append(out, userNodeOrderItem{NodeType: userNodeTypeForward, NodeID: id})
	}

	if len(customNodeIDs) > 0 {
		var nodes []model.CustomNode
		if err := visibleCustomNodes(db).Where("id IN ?", customNodeIDs).
			Order("sort_order, id").Find(&nodes).Error; err != nil {
			return nil, err
		}
		for _, node := range nodes {
			out = append(out, userNodeOrderItem{NodeType: userNodeTypeCustom, NodeID: node.ID})
		}
	}
	return out, nil
}

func orderedUserNodeOrder(db *gorm.DB, userID uint, inboundIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	return orderedUserNodeOrderWithEndpoints(db, userID, inboundIDs, nil, nil, customNodeIDs)
}

func orderedUserNodeOrderWithForwards(db *gorm.DB, userID uint, inboundIDs, forwardIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	return orderedUserNodeOrderWithEndpoints(db, userID, inboundIDs, nil, forwardIDs, customNodeIDs)
}

// orderedUserNodeOrderWithEndpoints applies a saved personal order, filters removed
// or unassigned nodes, and appends new assignments in canonical order.
func orderedUserNodeOrderWithEndpoints(db *gorm.DB, userID uint, inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs []uint) ([]userNodeOrderItem, error) {
	canonical, err := canonicalUserNodeOrderWithEndpoints(db, inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs)
	if err != nil {
		return nil, err
	}
	valid := userNodeSet(inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs)
	var saved []model.UserNodeOrder
	if err := db.Where("user_id = ?", userID).Order("sort_order, id").Find(&saved).Error; err != nil {
		return nil, err
	}
	out := make([]userNodeOrderItem, 0, len(canonical))
	seen := make(map[string]bool, len(canonical))
	for _, row := range saved {
		item := userNodeOrderItem{
			NodeType:   row.NodeType,
			NodeID:     row.NodeID,
			CustomName: strings.TrimSpace(row.CustomName),
		}
		if !valid[userNodeKey(item)] || seen[userNodeKey(item)] {
			continue
		}
		seen[userNodeKey(item)] = true
		out = append(out, item)
	}
	for _, item := range canonical {
		if !seen[userNodeKey(item)] {
			seen[userNodeKey(item)] = true
			out = append(out, item)
		}
	}
	return out, nil
}

func validateUserNodeOrder(order []userNodeOrderItem, inboundIDs, customNodeIDs []uint) error {
	return validateUserNodeOrderWithEndpoints(order, inboundIDs, nil, nil, customNodeIDs)
}

func validateUserNodeOrderWithForwards(order []userNodeOrderItem, inboundIDs, forwardIDs, customNodeIDs []uint) error {
	return validateUserNodeOrderWithEndpoints(order, inboundIDs, nil, forwardIDs, customNodeIDs)
}

func validateUserNodeOrderWithEndpoints(order []userNodeOrderItem, inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs []uint) error {
	expected := userNodeSet(inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs)
	if len(order) != len(expected) {
		return errInvalidUserNodeOrder
	}
	seen := make(map[string]bool, len(order))
	for i := range order {
		item := &order[i]
		if item.NodeID == 0 || (item.NodeType != userNodeTypeManaged && item.NodeType != userNodeTypeManagedIPv6 && item.NodeType != userNodeTypeForward && item.NodeType != userNodeTypeCustom) {
			return errInvalidUserNodeOrder
		}
		key := userNodeKey(*item)
		if !expected[key] || seen[key] {
			return errInvalidUserNodeOrder
		}
		item.CustomName = strings.TrimSpace(item.CustomName)
		if strings.ContainsAny(item.CustomName, "\r\n\t") || utf8.RuneCountInString(item.CustomName) > 128 {
			return errInvalidUserNodeCustomName
		}
		seen[key] = true
	}
	return nil
}

func saveUserNodeOrder(tx *gorm.DB, userID uint, order []userNodeOrderItem) error {
	if err := tx.Where("user_id = ?", userID).Delete(&model.UserNodeOrder{}).Error; err != nil {
		return err
	}
	if len(order) == 0 {
		return nil
	}
	rows := make([]model.UserNodeOrder, len(order))
	for i, item := range order {
		rows[i] = model.UserNodeOrder{
			UserID:     userID,
			NodeType:   item.NodeType,
			NodeID:     item.NodeID,
			SortOrder:  i,
			CustomName: strings.TrimSpace(item.CustomName),
		}
	}
	return tx.Create(&rows).Error
}

func (a *App) getUserAccess(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var user model.User
	if err := a.db.First(&user, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	access, err := effectiveUserAccess(a.db, &user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"access": access})
}

func (a *App) userHasUsageStats(user *model.User) (bool, error) {
	since := time.Now().Add(-30 * 24 * time.Hour).UTC().Truncate(time.Hour)
	var recorded int64
	if err := a.db.Model(&model.TrafficUserHourly{}).
		Where("user_id = ? AND bucket >= ? AND (upload > 0 OR download > 0)", user.ID, since).
		Limit(1).
		Count(&recorded).Error; err != nil {
		return false, err
	}
	if recorded > 0 {
		return true, nil
	}

	var inbounds []model.Inbound
	if len(user.InboundIDs) > 0 || len(user.InboundIPv6IDs) > 0 {
		ids := make([]uint, 0, len(user.InboundIDs)+len(user.InboundIPv6IDs))
		ids = append(ids, user.InboundIDs...)
		ids = append(ids, user.InboundIPv6IDs...)
		if err := a.db.Select("id", "type", "settings").Where("id IN ?", ids).Find(&inbounds).Error; err != nil {
			return false, err
		}
	} else if len(user.ServerIDs) > 0 {
		if err := a.db.Select("id", "type", "settings").Where("server_id IN ?", user.ServerIDs).Find(&inbounds).Error; err != nil {
			return false, err
		}
	}
	for i := range inbounds {
		var settings singbox.InboundSettings
		if len(inbounds[i].Settings) > 0 && json.Unmarshal(inbounds[i].Settings, &settings) != nil {
			continue
		}
		if settings.UseMultiUser(string(inbounds[i].Type)) {
			return true, nil
		}
	}
	return false, nil
}

// getUser exposes a subscription link only through the admin-only detail route,
// never in the user list or by changing the authenticated user's identity.
func (a *App) getUser(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var user model.User
	if err := a.db.First(&user, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "暂时无法读取用户，请稍后重试"})
		}
		return
	}
	a.flushTraffic()
	hasUsageStats, err := a.userHasUsageStats(&user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "暂时无法读取用户统计，请稍后重试"})
		return
	}
	detail := struct {
		model.User
		SubFetches24h int64 `json:"sub_fetches_24h"`
		HasUsageStats bool  `json:"has_usage_stats"`
	}{User: user, HasUsageStats: hasUsageStats}
	if err := a.db.Model(&model.SubscriptionFetch{}).
		Where("user_id = ? AND created_at >= ?", id, time.Now().Add(-24*time.Hour)).
		Count(&detail.SubFetches24h).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "暂时无法读取订阅记录，请稍后重试"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": detail, "subscription_url": a.subURL(user.SubToken)})
}

func (a *App) updateUserAccess(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var req userAccessReq
	if !bindJSON(c, &req) {
		return
	}
	if req.InboundIDs == nil || req.CustomNodeIDs == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "inbound_ids 和 custom_node_ids 必须是数组"})
		return
	}
	serverIDs := []uint(nil)
	if req.ServerIDs != nil {
		serverIDs = normalizedIDs(*req.ServerIDs)
	}
	inboundIDs := normalizedIDs(*req.InboundIDs)
	var inboundIPv6IDs []uint
	if req.InboundIPv6IDs != nil {
		inboundIPv6IDs = normalizedIDs(*req.InboundIPv6IDs)
	}
	customNodeIDs := normalizedIDs(*req.CustomNodeIDs)
	var forwardIDs []uint
	if req.ForwardIDs != nil {
		forwardIDs = normalizedIDs(*req.ForwardIDs)
	}
	if rejectTooManyIDs(c, serverIDs, inboundIDs, inboundIPv6IDs, forwardIDs, customNodeIDs) {
		return
	}
	if req.NodeOrder != nil && len(*req.NodeOrder) > maxBatchIDs {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("节点排序数量不能超过 %d", maxBatchIDs)})
		return
	}
	a.userAccessMu.Lock()
	defer a.userAccessMu.Unlock()
	var user model.User
	if err := a.db.First(&user, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	oldProvisionedServerIDs, err := userProvisionedServerIDs(a.db, &user)
	if err != nil {
		oldProvisionedServerIDs = append([]uint(nil), user.ServerIDs...)
	}
	prevIPv6IDs := normalizedIDs(user.InboundIPv6IDs)
	if req.InboundIPv6IDs == nil {
		inboundIPv6IDs = prevIPv6IDs
	}

	unlockAudience := a.subscriptionManager().lockAudience()
	defer unlockAudience()
	err = a.db.Transaction(func(tx *gorm.DB) error {
		unionInboundIDs := normalizedIDs(append(append([]uint(nil), inboundIDs...), inboundIPv6IDs...))
		inboundsByID, inboundServerIDs, err := loadAndValidateInbounds(tx, unionInboundIDs)
		if err != nil {
			return err
		}
		if err := validateIPv6InboundServers(tx, inboundsByID, inboundIPv6IDs, prevIPv6IDs); err != nil {
			return err
		}

		managedOrderInboundIDs := inboundIDs
		if req.ServerIDs != nil && len(inboundIDs) == 0 && len(inboundIPv6IDs) == 0 {
			if len(serverIDs) > 0 {
				var serverCount int64
				if err := tx.Model(&model.Server{}).Where("id IN ?", serverIDs).Count(&serverCount).Error; err != nil {
					return err
				}
				if serverCount != int64(len(serverIDs)) {
					return errInvalidServerAccess
				}
				if err := tx.Model(&model.Inbound{}).Where("server_id IN ?", serverIDs).Pluck("id", &managedOrderInboundIDs).Error; err != nil {
					return err
				}
				managedOrderInboundIDs = normalizedIDs(managedOrderInboundIDs)
			}
			user.ServerIDs = serverIDs
			user.InboundIDs = []uint{}
			user.InboundIPv6IDs = []uint{}
		} else {
			user.ServerIDs = normalizedIDs(inboundServerIDs)
			user.InboundIDs = inboundIDs
			user.InboundIPv6IDs = inboundIPv6IDs
		}

		effectiveForwardIDs := normalizedIDs(user.ForwardIDs)
		if req.ForwardIDs != nil {
			if len(forwardIDs) > 0 {
				var validForwardCount int64
				if err := tx.Model(&model.PortForward{}).
					Where("id IN ? AND target_type = ? AND target_inbound_id > 0", forwardIDs, model.ForwardTargetInbound).
					Count(&validForwardCount).Error; err != nil {
					return err
				}
				if validForwardCount != int64(len(forwardIDs)) {
					return errInvalidForwardAccess
				}
			}
			user.ForwardIDs = forwardIDs
			effectiveForwardIDs = forwardIDs
		} else if len(effectiveForwardIDs) > 0 {
			var filtered []uint
			if err := tx.Model(&model.PortForward{}).
				Where("id IN ? AND target_type = ? AND target_inbound_id > 0", effectiveForwardIDs, model.ForwardTargetInbound).
				Pluck("id", &filtered).Error; err != nil {
				return err
			}
			effectiveForwardIDs = normalizedIDs(filtered)
		}

		var nodes []model.CustomNode
		if err := visibleCustomNodes(tx).Order("id").Find(&nodes).Error; err != nil {
			return err
		}
		knownCustomIDs := make(map[uint]bool, len(nodes))
		for i := range nodes {
			knownCustomIDs[nodes[i].ID] = true
		}
		for _, customID := range customNodeIDs {
			if !knownCustomIDs[customID] {
				return errInvalidCustomNodeAccess
			}
		}
		updateCols := []string{"ServerIDs", "InboundIDs", "InboundIPv6IDs", "UpdatedAt"}
		if req.ForwardIDs != nil {
			updateCols = append(updateCols, "ForwardIDs")
		}
		if err := tx.Model(&user).Select(updateCols).Updates(&user).Error; err != nil {
			return err
		}
		selectedCustomIDs := make(map[uint]bool, len(customNodeIDs))
		for _, customID := range customNodeIDs {
			selectedCustomIDs[customID] = true
		}
		for i := range nodes {
			want := selectedCustomIDs[nodes[i].ID]
			if nodes[i].HasUser(user.ID) == want {
				continue
			}
			if nodes[i].AllUsers {
				nodes[i].ExcludedUserIDs = setID(nodes[i].ExcludedUserIDs, user.ID, !want)
			} else {
				nodes[i].UserIDs = setID(nodes[i].UserIDs, user.ID, want)
			}
			if err := tx.Model(&nodes[i]).Select("UserIDs", "ExcludedUserIDs", "UpdatedAt").Updates(&nodes[i]).Error; err != nil {
				return err
			}
		}

		var order []userNodeOrderItem
		if req.NodeOrder != nil {
			order = append([]userNodeOrderItem(nil), (*req.NodeOrder)...)
			if err := validateUserNodeOrderWithEndpoints(order, managedOrderInboundIDs, inboundIPv6IDs, effectiveForwardIDs, customNodeIDs); err != nil {
				return err
			}
		} else {
			// Older clients only send assignment arrays. Preserve any saved
			// personal order and append newly assigned nodes deterministically.
			var err error
			order, err = orderedUserNodeOrderWithEndpoints(tx, user.ID, managedOrderInboundIDs, inboundIPv6IDs, effectiveForwardIDs, customNodeIDs)
			if err != nil {
				return err
			}
		}
		return saveUserNodeOrder(tx, user.ID, order)
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errInvalidServerAccess) || errors.Is(err, errInvalidInboundAccess) || errors.Is(err, errInvalidInboundIPv6Access) || errors.Is(err, errInvalidForwardAccess) || errors.Is(err, errInvalidCustomNodeAccess) || errors.Is(err, errInvalidUserNodeOrder) || errors.Is(err, errInvalidUserNodeCustomName) {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	newProvisionedServerIDs, err := userProvisionedServerIDs(a.db, &user)
	if err != nil {
		newProvisionedServerIDs = user.ServerIDs
	}
	a.refreshUserProxyAccess(oldProvisionedServerIDs, newProvisionedServerIDs)
	access, err := effectiveUserAccess(a.db, &user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"access": access})
}

func loadAndValidateInbounds(db *gorm.DB, inboundIDs []uint) (map[uint]model.Inbound, []uint, error) {
	byID := make(map[uint]model.Inbound, len(inboundIDs))
	serverIDs := make([]uint, 0, len(inboundIDs))
	if len(inboundIDs) == 0 {
		return byID, serverIDs, nil
	}
	var inbounds []model.Inbound
	if err := db.Where("id IN ?", inboundIDs).Find(&inbounds).Error; err != nil {
		return nil, nil, err
	}
	if len(inbounds) != len(inboundIDs) {
		return nil, nil, errInvalidInboundAccess
	}
	for i := range inbounds {
		byID[inbounds[i].ID] = inbounds[i]
		serverIDs = append(serverIDs, inbounds[i].ServerID)
	}
	return byID, normalizedIDs(serverIDs), nil
}

func validateIPv6InboundServers(db *gorm.DB, inboundsByID map[uint]model.Inbound, inboundIPv6IDs, alreadyAssigned []uint) error {
	if len(inboundIPv6IDs) == 0 {
		return nil
	}
	existing := make(map[uint]bool, len(alreadyAssigned))
	for _, id := range alreadyAssigned {
		existing[id] = true
	}
	neededServers := make([]uint, 0, len(inboundIPv6IDs))
	for _, id := range inboundIPv6IDs {
		if existing[id] {
			continue
		}
		if ib, ok := inboundsByID[id]; ok {
			neededServers = append(neededServers, ib.ServerID)
		}
	}
	neededServers = normalizedIDs(neededServers)
	if len(neededServers) == 0 {
		return nil
	}
	var servers []model.Server
	if err := db.Where("id IN ?", neededServers).Find(&servers).Error; err != nil {
		return err
	}
	serversByID := make(map[uint]model.Server, len(servers))
	for i := range servers {
		serversByID[servers[i].ID] = servers[i]
	}
	for _, id := range inboundIPv6IDs {
		if existing[id] {
			continue
		}
		ib, ok := inboundsByID[id]
		if !ok {
			return errInvalidInboundAccess
		}
		srv, hasServer := serversByID[ib.ServerID]
		if !hasServer || serverIPv6Host(&srv) == "" {
			return errInvalidInboundIPv6Access
		}
	}
	return nil
}

// validateUserNodeIDs checks that every server and inbound referenced by the
// user's assignment actually exists, and keeps ServerIDs consistent with
// non-empty InboundIDs or InboundIPv6IDs (the inbound's server is always
// included). Mirrors updateUserAccess so both write paths reject bad IDs.
func (a *App) validateUserNodeIDs(u *model.User) error {
	return a.validateUserNodeIDsWithPrevIPv6(u, nil)
}

func (a *App) validateUserNodeIDsWithPrevIPv6(u *model.User, prevIPv6IDs []uint) error {
	if len(u.ServerIDs) > 0 {
		var servers int64
		if err := a.db.Model(&model.Server{}).Where("id IN ?", u.ServerIDs).Count(&servers).Error; err != nil {
			return err
		}
		if servers != int64(len(u.ServerIDs)) {
			return errors.New("服务器列表包含不存在的受管服务器")
		}
	}
	unionInboundIDs := normalizedIDs(append(append([]uint(nil), u.InboundIDs...), u.InboundIPv6IDs...))
	if len(unionInboundIDs) > 0 {
		inboundsByID, inboundServerIDs, err := loadAndValidateInbounds(a.db, unionInboundIDs)
		if err != nil {
			return err
		}
		if err := validateIPv6InboundServers(a.db, inboundsByID, u.InboundIPv6IDs, prevIPv6IDs); err != nil {
			return err
		}
		// A user assigned specific inbounds must also be provisioned on the
		// servers that own them, otherwise proxy-access refreshes would miss
		// those servers. Merge them so the two lists can never drift.
		serverSet := make(map[uint]bool, len(u.ServerIDs)+len(inboundServerIDs))
		for _, id := range u.ServerIDs {
			serverSet[id] = true
		}
		for _, serverID := range inboundServerIDs {
			serverSet[serverID] = true
		}
		merged := make([]uint, 0, len(serverSet))
		for id := range serverSet {
			merged = append(merged, id)
		}
		u.ServerIDs = normalizedIDs(merged)
	}
	if len(u.ForwardIDs) > 0 {
		var validCount int64
		if err := a.db.Model(&model.PortForward{}).
			Where("id IN ? AND target_type = ? AND target_inbound_id > 0", u.ForwardIDs, model.ForwardTargetInbound).
			Count(&validCount).Error; err != nil {
			return err
		}
		if validCount != int64(len(u.ForwardIDs)) {
			return errInvalidForwardAccess
		}
	}
	return nil
}

func (a *App) listUsers(c *gin.Context) {
	view := c.Query("view")
	switch view {
	case "picker":
		var users []struct {
			ID    uint   `json:"id"`
			Email string `json:"email"`
		}
		if err := a.db.Model(&model.User{}).Select("id", "email").Order("id").Find(&users).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"users": users})
		return
	case "usage":
		a.flushTraffic()
		totals, err := userTrafficTotalsSince(a.db.WithContext(c.Request.Context()), time.Now().Add(-30*24*time.Hour))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"usage": totals})
		return
	}

	var users []model.User
	if err := a.db.Order("id").Find(&users).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var inbounds []model.Inbound
	if err := a.db.Select("id", "server_id").Find(&inbounds).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var forwards []model.PortForward
	if err := a.db.Select("id", "server_id", "target_type", "target_inbound_id").Find(&forwards).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var servers []model.Server
	if err := a.db.Select("id", "name").Order("id").Find(&servers).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	applyServerOrder(a.db, servers)
	var nodes []model.CustomNode
	if err := visibleCustomNodes(a.db).
		Select("enabled", "group", "all_users", "user_ids", "excluded_user_ids").Order("sort_order, id").Find(&nodes).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	inboundServers := make(map[uint]uint, len(inbounds))
	serverInboundCounts := make(map[uint]int)
	for i := range inbounds {
		inboundServers[inbounds[i].ID] = inbounds[i].ServerID
		serverInboundCounts[inbounds[i].ServerID]++
	}
	forwardByID := make(map[uint]model.PortForward, len(forwards))
	for _, f := range forwards {
		forwardByID[f.ID] = f
	}
	serverIndex := make(map[uint]int, len(servers))
	for i, s := range servers {
		serverIndex[s.ID] = i
	}
	summary := summarizeExternalNodes(nodes)
	summaries := make([]userSummary, 0, len(users))
	for i := range users {
		count := 0
		if len(users[i].InboundIDs) > 0 || len(users[i].InboundIPv6IDs) > 0 {
			seenPrimary := make(map[uint]bool, len(users[i].InboundIDs))
			for _, inboundID := range users[i].InboundIDs {
				if _, exists := inboundServers[inboundID]; exists && !seenPrimary[inboundID] {
					seenPrimary[inboundID] = true
					count++
				}
			}
			seenIPv6 := make(map[uint]bool, len(users[i].InboundIPv6IDs))
			for _, inboundID := range users[i].InboundIPv6IDs {
				if _, exists := inboundServers[inboundID]; exists && !seenIPv6[inboundID] {
					seenIPv6[inboundID] = true
					count++
				}
			}
		} else {
			seen := make(map[uint]bool, len(users[i].ServerIDs))
			for _, serverID := range users[i].ServerIDs {
				if !seen[serverID] {
					seen[serverID] = true
					count += serverInboundCounts[serverID]
				}
			}
		}
		names := []string{}
		seenServers := map[uint]bool{}
		for _, id := range users[i].ServerIDs {
			if seenServers[id] {
				continue
			}
			seenServers[id] = true
			if idx, ok := serverIndex[id]; ok {
				names = append(names, servers[idx].Name)
			} else {
				names = append(names, fmt.Sprintf("#%d", id))
			}
		}
		// Forward-only servers follow the configured server order, regardless of target type.
		var relayIndexes []int
		for _, id := range normalizedIDs(users[i].ForwardIDs) {
			f, ok := forwardByID[id]
			if !ok {
				continue
			}
			if f.TargetType == model.ForwardTargetInbound && f.TargetInboundID > 0 {
				count++
			}
			if idx, ok := serverIndex[f.ServerID]; ok && !seenServers[f.ServerID] {
				seenServers[f.ServerID] = true
				relayIndexes = append(relayIndexes, idx)
			}
		}
		sort.Ints(relayIndexes)
		for _, idx := range relayIndexes {
			names = append(names, servers[idx].Name)
		}
		externalCount, groups := summary.forUser(users[i].ID)
		count += externalCount
		summaries = append(summaries, userSummary{User: users[i], NodeCount: count, ServerNames: names, ExternalGroups: groups})
	}
	if view == "summary" {
		c.JSON(http.StatusOK, gin.H{"users": summaries})
		return
	}
	activity, err := subscriptionActivitySince(a.db, time.Now().Add(-24*time.Hour))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	a.flushTraffic()
	traffic30d, err := userTrafficTotalsSince(a.db, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	items := make([]userListItem, 0, len(users))
	for _, summary := range summaries {
		recent := activity[summary.ID]
		usage := traffic30d[summary.ID]
		items = append(items, userListItem{
			userSummary: summary, SubFetches24h: recent.Fetches, SubIPs24h: recent.IPs,
			TrafficUpload30d: usage.Upload, TrafficDownload30d: usage.Download,
		})
	}
	c.JSON(http.StatusOK, gin.H{"users": items})
}

func (a *App) createUser(c *gin.Context) {
	var req userReq
	if !bindJSON(c, &req) {
		return
	}
	if rejectTooManyIDs(c, req.ServerIDs, req.InboundIDs, req.InboundIPv6IDs, req.ForwardIDs) {
		return
	}
	a.userAccessMu.Lock()
	defer a.userAccessMu.Unlock()
	email, normalizedEmail, err := validateUsername(req.Email)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if reservedTrafficUsername(email) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errUsernameReserved.Error()})
		return
	}
	var cnt int64
	if err := a.db.Model(&model.User{}).
		Where("email_normalized = ? OR (email_normalized IS NULL AND LOWER(email) = ?)", normalizedEmail, normalizedEmail).
		Count(&cnt).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cnt > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
		return
	}
	u := &model.User{
		Email:           email,
		EmailNormalized: &normalizedEmail,
		Role:            model.RoleUser,
		ServerIDs:       normalizedIDs(req.ServerIDs),
		InboundIDs:      normalizedIDs(req.InboundIDs),
		InboundIPv6IDs:  normalizedIDs(req.InboundIPv6IDs),
		ForwardIDs:      normalizedIDs(req.ForwardIDs),
		ExpireAt:        unixToTime(req.ExpireAt),
		SubToken:        randHex(16),
		ProxyToken:      randHex(32),
	}
	// Validate before writing so a stale node assignment cannot create a
	// subscriber with access data that does not exist.
	if err := a.validateUserNodeIDs(u); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	u.Enabled = enabled
	if err := a.db.Create(u).Error; err != nil {
		if duplicateDatabaseError(err) {
			c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	provisioned, err := userProvisionedServerIDs(a.db, u)
	if err != nil {
		provisioned = u.ServerIDs
	}
	a.refreshUserProxyAccess(provisioned)
	c.JSON(http.StatusOK, gin.H{"user": u})
}

func (a *App) updateUser(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var req userReq
	if !bindJSON(c, &req) {
		return
	}
	if rejectTooManyIDs(c, req.ServerIDs, req.InboundIDs, req.InboundIPv6IDs, req.ForwardIDs) {
		return
	}
	a.userAccessMu.Lock()
	defer a.userAccessMu.Unlock()
	var u model.User
	if err := a.db.First(&u, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	oldProvisionedServerIDs, err := userProvisionedServerIDs(a.db, &u)
	if err != nil {
		oldProvisionedServerIDs = append([]uint(nil), u.ServerIDs...)
	}
	revokeSessions := false
	columns := make([]string, 0, 9)

	if req.Email != "" {
		email, normalizedEmail, err := validateUsername(req.Email)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var cnt int64
		if err := a.db.Model(&model.User{}).
			Where("id <> ? AND (email_normalized = ? OR (email_normalized IS NULL AND LOWER(email) = ?))", u.ID, normalizedEmail, normalizedEmail).
			Count(&cnt).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if cnt > 0 {
			c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
			return
		}
		if normalizeUsername(u.Email) != normalizedEmail && reservedTrafficUsername(email) {
			c.JSON(http.StatusBadRequest, gin.H{"error": errUsernameReserved.Error()})
			return
		}
		u.Email = email
		u.EmailNormalized = &normalizedEmail
		columns = append(columns, "Email", "EmailNormalized")
	}
	if u.Role == model.RoleAdmin && req.Password != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请在「设置 → 安全」中修改密码"})
		return
	}
	accessChanged := false
	forwardChanged := false
	prevIPv6IDs := normalizedIDs(u.InboundIPv6IDs)
	if req.ServerIDs != nil {
		u.ServerIDs = normalizedIDs(req.ServerIDs)
		accessChanged = true
	}
	// A nil slice means "not sent"; an empty one means "cleared" (= all inbounds).
	if req.InboundIDs != nil {
		u.InboundIDs = normalizedIDs(req.InboundIDs)
		accessChanged = true
	}
	if req.InboundIPv6IDs != nil {
		u.InboundIPv6IDs = normalizedIDs(req.InboundIPv6IDs)
		accessChanged = true
	}
	if req.ForwardIDs != nil {
		u.ForwardIDs = normalizedIDs(req.ForwardIDs)
		forwardChanged = true
	}

	// Validate the assigned node lists the same way updateUserAccess does, so an
	// API client passing a stale/nonexistent ID gets a clear 400 instead of a
	// silently dropped assignment.
	if err := a.validateUserNodeIDsWithPrevIPv6(&u, prevIPv6IDs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.ExpireAt != nil {
		u.ExpireAt = unixToTime(req.ExpireAt)
		columns = append(columns, "ExpireAt")
	}
	if req.Enabled != nil {
		if u.Role == model.RoleAdmin && !*req.Enabled {
			c.JSON(http.StatusBadRequest, gin.H{"error": "不能停用管理员账号"})
			return
		}
		if u.Enabled != *req.Enabled {
			revokeSessions = true
		}
		u.Enabled = *req.Enabled
		columns = append(columns, "Enabled")
	}
	if accessChanged {
		// validateUserNodeIDs may merge the owning server of a selected inbound.
		columns = append(columns, "ServerIDs", "InboundIDs", "InboundIPv6IDs")
	}
	if forwardChanged {
		columns = append(columns, "ForwardIDs")
	}
	if len(columns) > 0 {
		err := a.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.User{}).Where("id = ?", u.ID).Select(columns).Updates(&u).Error; err != nil {
				return err
			}
			if revokeSessions {
				return tx.Model(&model.User{}).Where("id = ?", u.ID).
					UpdateColumn("token_version", gorm.Expr("token_version + 1")).Error
			}
			return nil
		})
		if err != nil {
			if duplicateDatabaseError(err) {
				c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	if err := a.db.First(&u, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	newProvisionedServerIDs, err := userProvisionedServerIDs(a.db, &u)
	if err != nil {
		newProvisionedServerIDs = u.ServerIDs
	}
	a.refreshUserProxyAccess(oldProvisionedServerIDs, newProvisionedServerIDs)
	c.JSON(http.StatusOK, gin.H{"user": u})
}

func duplicateDatabaseError(err error) bool {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") ||
		strings.Contains(message, "duplicate entry")
}

func (a *App) deleteUser(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	a.userAccessMu.Lock()
	defer a.userAccessMu.Unlock()
	var u model.User
	if err := a.db.First(&u, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	if u.Role == model.RoleAdmin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "不能删除管理员账号"})
		return
	}
	unlockAudience := a.subscriptionManager().lockAudience()
	defer unlockAudience()
	oldProvisionedServerIDs, err := userProvisionedServerIDs(a.db, &u)
	if err != nil {
		oldProvisionedServerIDs = u.ServerIDs
	}
	if a.hub != nil && a.hub.traffic != nil {
		a.hub.traffic.dropUser(id)
	}
	err = a.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&model.User{}, id).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", id).Delete(&model.UserNodeOrder{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", id).Delete(&model.TrafficUserHourly{}).Error; err != nil {
			return err
		}
		// Drop the deleted user from every custom node's audience lists so no
		// stale ID lingers (it would be invisible today but could matter if an
		// ID is ever reused after a backup restore / manual insert).
		var nodes []model.CustomNode
		if err := tx.Order("id").Find(&nodes).Error; err != nil {
			return err
		}
		for i := range nodes {
			n := &nodes[i]
			changed := false
			if ids := removeID(n.UserIDs, id); len(ids) != len(n.UserIDs) {
				n.UserIDs = ids
				changed = true
			}
			if ids := removeID(n.ExcludedUserIDs, id); len(ids) != len(n.ExcludedUserIDs) {
				n.ExcludedUserIDs = ids
				changed = true
			}
			if changed {
				if err := tx.Model(n).Select("UserIDs", "ExcludedUserIDs", "UpdatedAt").Updates(n).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if a.hub != nil && a.hub.traffic != nil {
		a.hub.traffic.dropUser(id)
	}
	a.refreshUserProxyAccess(oldProvisionedServerIDs)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// removeID returns ids without the given value, preserving order. The caller
// detects change by comparing lengths (IDs are unique and normalized).
func removeID(ids []uint, id uint) []uint {
	out := make([]uint, 0, len(ids))
	for _, existing := range ids {
		if existing != id {
			out = append(out, existing)
		}
	}
	return out
}
