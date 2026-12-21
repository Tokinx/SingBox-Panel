package panel

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/clashrender"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/region"
	"github.com/tokinx/singbox-panel/internal/domain/singbox"
)

// node bundles a server+inbound for a subscriber.
type node struct {
	orderType string
	orderID   uint
	tag       string
	name      string
	server    string
	port      int
	typ       string
	region    string // ISO-ish region code (US/HK/JP…) for the dashboard map; may be empty
	settings  singbox.InboundSettings
	user      singbox.ProxyUser
	udp       *bool // nil keeps the historical default: UDP enabled
}

func (n node) udpEnabled() bool {
	if n.typ == "http" {
		return false
	}
	return n.udp == nil || *n.udp
}

// userActive reports whether an account may still pull config from the panel.
// Expiry is checked directly rather than trusting Enabled, which the reconciler
// only flips on its next tick.
func userActive(u *model.User) bool {
	return u.Enabled && !u.Expired(time.Now())
}

// handleSubscription serves a user's subscription in the requested format.
func (a *App) handleSubscription(c *gin.Context) {
	// The subscription URL is a bearer credential and the response carries the
	// node secrets in plaintext — never let any intermediate cache store it.
	c.Header("Cache-Control", "no-store")
	token := c.Param("token")
	var user model.User
	if err := a.db.Where("sub_token = ?", token).First(&user).Error; err != nil {
		c.String(http.StatusNotFound, "not found")
		return
	}
	defer func() { a.recordSubscriptionFetch(c, &user, subFormat(c), c.Writer.Status()) }()
	// A disabled or expired account must stop receiving nodes. Report the expiry
	// so the client can show why, but hand out nothing.
	if !userActive(&user) {
		setSubscriptionUserinfo(c, &user)
		c.String(http.StatusForbidden, "account disabled or expired")
		return
	}

	nodes, err := a.gatherNodesWithError(&user)
	if err != nil {
		c.String(http.StatusServiceUnavailable, "subscription temporarily unavailable")
		return
	}

	// Usage header consumed by many clients to display quota.
	setSubscriptionUserinfo(c, &user)

	switch subFormat(c) {
	case "sing-box", "singbox":
		a.writeSingbox(c, nodes)
	case "clash-nodes":
		a.writeClashNodes(c, nodes)
	case "clash", "clash-meta", "clashmeta":
		if isTruthyQuery(c.Query("nodes")) || isTruthyQuery(c.Query("raw")) {
			a.writeClashNodes(c, nodes)
		} else {
			a.writeClashProfile(c, nodes)
		}
	case "shadowrocket":
		a.writeShadowrocket(c, nodes)
	case "surge":
		a.writeSurge(c, nodes)
	default:
		a.writeLinks(c, nodes)
	}
}

func subFormat(c *gin.Context) string {
	if f := strings.ToLower(c.Query("target")); f != "" {
		return f
	}
	if f := strings.ToLower(c.Query("flag")); f != "" {
		return f
	}
	ua := strings.ToLower(c.GetHeader("User-Agent"))
	switch {
	case strings.Contains(ua, "sing-box"), strings.Contains(ua, "singbox"):
		return "sing-box"
	case strings.Contains(ua, "shadowrocket"):
		return "shadowrocket"
	case strings.Contains(ua, "clash"), strings.Contains(ua, "mihomo"), strings.Contains(ua, "stash"):
		return "clash"
	case strings.Contains(ua, "surge"):
		return "surge"
	default:
		return "links"
	}
}

func setSubscriptionUserinfo(c *gin.Context, u *model.User) {
	// Only expiry is reported until sing-box exposes exact authenticated-user
	// byte counters. Emitting upload/download/total=0 would make clients display
	// a bogus quota, so unknown traffic fields are deliberately omitted.
	if u.ExpireAt != nil {
		c.Header("Subscription-Userinfo", fmt.Sprintf("expire=%d", u.ExpireAt.Unix()))
	}
	c.Header("Profile-Update-Interval", "12")
}

// gatherNodes returns the subscribable nodes for a user: the panel-managed
// inbounds the user is granted, plus any enabled custom (external) nodes
// scoped to them or to everyone.
func (a *App) gatherNodes(user *model.User) []node {
	nodes, _ := a.gatherNodesWithError(user)
	return nodes
}

// gatherNodesWithError returns a complete node set or an error.  Subscription
// responses must never turn a transient database failure into a valid-looking
// empty subscription, which clients could cache as a node deletion.
func (a *App) gatherNodesWithError(user *model.User) ([]node, error) {
	var out []node
	var relayForwardsByServer map[uint][]model.PortForward
	var relayServerIDs []uint
	var forwards []model.PortForward
	if len(user.ForwardIDs) > 0 {
		if err := a.db.Where("id IN ? AND target_type = ? AND target_inbound_id > 0 AND enabled = ?",
			user.ForwardIDs, model.ForwardTargetInbound, true).Order("id").Find(&forwards).Error; err != nil {
			return nil, err
		}
		if len(forwards) > 0 {
			relayForwardsByServer = make(map[uint][]model.PortForward)
			for _, f := range forwards {
				if !user.HasForward(f.ID) {
					continue
				}
				relayForwardsByServer[f.ServerID] = append(relayForwardsByServer[f.ServerID], f)
				relayServerIDs = append(relayServerIDs, f.ServerID)
			}
		}
	}

	allServerIDs := mergeServerIDs(user.ServerIDs, relayServerIDs)
	if len(allServerIDs) > 0 {
		var servers []model.Server
		if err := a.db.Select("ID", "Name", "Region", "Address", "PublicIP", "PublicIPv6", "IPv6Mode", "AddressV6").
			Where("id IN ?", allServerIDs).Order("id").Find(&servers).Error; err != nil {
			return nil, err
		}
		applyServerOrder(a.db, servers)

		byServer := make(map[uint][]model.Inbound)
		if len(user.ServerIDs) > 0 {
			var inbounds []model.Inbound
			if err := a.db.Select("id", "server_id", "tag", "type", "listen_port", "settings").
				Where("server_id IN ? AND enabled = ?", user.ServerIDs, true).Order("id").Find(&inbounds).Error; err != nil {
				return nil, err
			}
			for _, ib := range inbounds {
				byServer[ib.ServerID] = append(byServer[ib.ServerID], ib)
			}
		}
		targets, err := loadForwardTargets(a.db, forwards)
		if err != nil {
			return nil, err
		}

		for i := range servers {
			srv := &servers[i]
			host, hostErr := serverPrimaryHost(srv)
			if hostErr != nil {
				host = ""
			}
			ipv6Host := serverIPv6Host(srv)
			if host == "" && ipv6Host == "" {
				continue
			}
			if user.HasServer(srv.ID) {
				first := len(out)
				for _, ib := range byServer[srv.ID] {
					hasPrimary := host != "" && user.HasPrimaryInbound(srv.ID, ib.ID)
					hasIPv6 := ipv6Host != "" && user.HasIPv6Inbound(srv.ID, ib.ID)
					if !hasPrimary && !hasIPv6 {
						continue
					}
					st, identity, ok, err := buildInboundNodeSettings(user, ib)
					if err != nil {
						return nil, err
					}
					if !ok {
						continue
					}
					if hasPrimary {
						out = append(out, node{
							orderType: userNodeTypeManaged,
							orderID:   ib.ID,
							tag:       ib.Tag,
							server:    host,
							port:      ib.ListenPort,
							typ:       string(ib.Type),
							region:    srv.Region,
							settings:  st,
							user:      identity,
						})
					}
					if hasIPv6 {
						stV6 := st
						applyIPv6TLSServerName(&stV6, host, ipv6Host)
						out = append(out, node{
							orderType: userNodeTypeManagedIPv6,
							orderID:   ib.ID,
							tag:       ib.Tag,
							server:    ipv6Host,
							port:      ib.ListenPort,
							typ:       string(ib.Type),
							region:    srv.Region,
							settings:  stV6,
							user:      identity,
						})
					}
				}
				nameServerNodes(srv.Name, out[first:])
			}
			if host != "" {
				if serverForwards := relayForwardsByServer[srv.ID]; len(serverForwards) > 0 {
					fwdNodes, err := targets.build(srv, host, serverForwards, user, true)
					if err != nil {
						return nil, err
					}
					out = append(out, fwdNodes...)
				}
			}
		}
	}

	// Custom external nodes carry their own credentials (share link or the
	// structured protocol fields), so no per-user derivation happens here.
	var customs []model.CustomNode
	// Select authorized IDs and load their details in one SQLite snapshot.
	// An IN subquery avoids bind limits and a second trip for all-user nodes.
	ids := authorizedCustomNodeIDs(a.db, user.ID).Where("enabled = ?", true)
	if err := a.db.Select("id", "all_users", "user_ids", "excluded_user_ids", "name", "link", "protocol", "address", "port", "params").
		Where("id IN (?)", ids).Order("sort_order, id").Find(&customs).Error; err != nil {
		return nil, err
	}
	for i := range customs {
		c := &customs[i]
		if !c.HasUser(user.ID) {
			continue
		}
		if n, ok := a.customNodeToNode(c); ok {
			n.orderType = userNodeTypeCustom
			n.orderID = c.ID
			out = append(out, n)
		}
	}
	applyUserNodeOrder(a.db, user.ID, out)
	return out, nil
}

// applyUserNodeOrder applies per-user custom node display names and performs a
// stable mixed sort. Nodes absent from a saved order (for example, a newly
// assigned node) stay at the end in their existing canonical order until the
// administrator saves a new personal order.
func applyUserNodeOrder(db *gorm.DB, userID uint, nodes []node) {
	if len(nodes) == 0 {
		return
	}
	var rows []model.UserNodeOrder
	if err := db.Where("user_id = ?", userID).Order("sort_order, id").Find(&rows).Error; err != nil || len(rows) == 0 {
		return
	}
	positions := make(map[string]int, len(rows))
	customNames := make(map[string]string, len(rows))
	for i, row := range rows {
		key := row.NodeType + ":" + strconv.FormatUint(uint64(row.NodeID), 10)
		positions[key] = i
		if custom := strings.TrimSpace(row.CustomName); custom != "" {
			customNames[key] = custom
		}
	}
	for i := range nodes {
		key := nodes[i].orderType + ":" + strconv.FormatUint(uint64(nodes[i].orderID), 10)
		if custom := customNames[key]; custom != "" {
			nodes[i].name = custom
			if flagRegion := regionFromName(custom); flagRegion != "" {
				nodes[i].region = flagRegion
			}
		}
	}
	unknown := len(rows)
	if len(nodes) < 2 {
		return
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		pi, ok := positions[nodes[i].orderType+":"+strconv.FormatUint(uint64(nodes[i].orderID), 10)]
		if !ok {
			pi = unknown
		}
		pj, ok := positions[nodes[j].orderType+":"+strconv.FormatUint(uint64(nodes[j].orderID), 10)]
		if !ok {
			pj = unknown
		}
		return pi < pj
	})
}

// customNodeToNode converts a hand-added external node into a subscription
// node. Link-based nodes are parsed; structured nodes (snell & friends without
// a widely-supported share-link scheme) render from their fields directly.
func (a *App) customNodeToNode(c *model.CustomNode) (node, bool) {
	if strings.TrimSpace(c.Link) != "" {
		cn, err := singbox.ParseShareLink(c.Link)
		if err != nil {
			return node{}, false
		}
		if c.Name != "" {
			cn.Name = c.Name
		}
		return node{
			name:     cn.Name,
			server:   cn.Server,
			port:     cn.ServerPort,
			typ:      cn.Type,
			region:   regionFromName(cn.Name),
			settings: cn.Settings,
			user:     cn.User,
			udp:      cn.UDP,
		}, true
	}

	var p struct {
		UUID                  string         `json:"uuid"`
		Password              string         `json:"password"`
		Username              string         `json:"username"`
		HTTPPath              string         `json:"http_path"`
		HTTPHeaders           map[string]any `json:"http_headers"`
		Method                string         `json:"method"`
		SSPlugin              string         `json:"ss_plugin"`
		Plugin                string         `json:"plugin"`
		SSPluginOpts          map[string]any `json:"ss_plugin_opts"`
		Flow                  string         `json:"flow"`
		PacketEncoding        string         `json:"packet_encoding"`
		VMessSecurity         string         `json:"security"`
		VMessAlterID          int            `json:"alter_id"`
		TLS                   string         `json:"tls"` // none | tls | reality
		SNI                   string         `json:"sni"`
		PBK                   string         `json:"pbk"`
		SID                   string         `json:"sid"`
		Fingerprint           string         `json:"fingerprint"`
		Insecure              bool           `json:"insecure"`
		SkipCertVerify        bool           `json:"skip_cert_verify"`
		Transport             string         `json:"transport"` // tcp | ws | httpupgrade
		Network               string         `json:"network"`
		Path                  string         `json:"path"`
		Host                  string         `json:"host"`
		Headers               map[string]any `json:"headers"`
		MaxEarlyData          int            `json:"max_early_data"`
		EarlyDataHeaderName   string         `json:"early_data_header_name"`
		ALPN                  string         `json:"alpn"`
		Congestion            string         `json:"congestion_control"`
		CongestionController  string         `json:"congestion_controller"`
		UDPRelayMode          string         `json:"udp_relay_mode"`
		UDP                   *bool          `json:"udp"`
		UDPOverStream         bool           `json:"udp_over_stream"`
		Obfs                  string         `json:"obfs"`
		ObfsType              string         `json:"obfs_type"`
		ObfsPassword          string         `json:"obfs_password"`
		GeckoMinPacketSize    int            `json:"gecko_min_packet_size"`
		GeckoMaxPacketSize    int            `json:"gecko_max_packet_size"`
		UpMbps                int            `json:"up_mbps"`
		DownMbps              int            `json:"down_mbps"`
		IgnoreClientBandwidth bool           `json:"ignore_client_bandwidth"`
		ZeroRTTHandshake      bool           `json:"zero_rtt_handshake"`
		Heartbeat             string         `json:"heartbeat"`
		PSK                   string         `json:"psk"`
		Reuse                 bool           `json:"reuse"`
		Version               int            `json:"version"`
		ObfsMode              string         `json:"obfs_mode"`
		ObfsHost              string         `json:"obfs_host"`
		ObfsHostDash          string         `json:"obfs-host"`
		Mode                  string         `json:"mode"`
		PrivateKey            string         `json:"private_key"`
		PrivateKeyDash        string         `json:"private-key"`
		PublicKey             string         `json:"public_key"`
		PublicKeyDash         string         `json:"public-key"`
		PreSharedKey          string         `json:"pre_shared_key"`
		PreSharedKeyDash      string         `json:"pre-shared-key"`
		IP                    string         `json:"ip"`
		IPv6                  string         `json:"ipv6"`
		AllowedIPs            any            `json:"allowed_ips"`
		AllowedIPsDash        any            `json:"allowed-ips"`
		DNS                   any            `json:"dns"`
		Reserved              any            `json:"reserved"`
		MTU                   int            `json:"mtu"`
		PersistentKeepalive   *int           `json:"persistent_keepalive"`
		PersistentKeepaliveD  *int           `json:"persistent-keepalive"`
		DialerProxy           string         `json:"dialer_proxy"`
		DialerProxyDash       string         `json:"dialer-proxy"`
		RemoteDNSResolve      *bool          `json:"remote_dns_resolve"`
		RemoteDNSResolveDash  *bool          `json:"remote-dns-resolve"`
	}
	if len(c.Params) > 0 {
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return node{}, false
		}
	}
	protocol := singbox.NormalizeProtocol(c.Protocol)
	if strings.EqualFold(strings.TrimSpace(c.Protocol), "https") {
		p.TLS = "tls"
	}
	name := c.Name
	if name == "" {
		name = protocol + " " + c.Address
	}
	st := singbox.InboundSettings{SingleUser: true}
	u := singbox.ProxyUser{Name: "user"}

	buildTLS := func() {
		mode := strings.ToLower(strings.TrimSpace(p.TLS))
		if mode == "" && p.PBK != "" {
			mode = "reality"
		}
		if mode == "" {
			switch protocol {
			case "trojan", "anytls", "hysteria2", "hysteria", "tuic":
				mode = "tls"
			}
		}
		st.TLS.ServerName = strings.TrimSpace(p.SNI)
		st.TLS.Fingerprint = strings.TrimSpace(p.Fingerprint)
		st.TLS.Insecure = p.Insecure || p.SkipCertVerify
		for _, value := range strings.Split(p.ALPN, ",") {
			if value = strings.TrimSpace(value); value != "" {
				st.TLS.ALPN = append(st.TLS.ALPN, value)
			}
		}
		switch mode {
		case "reality":
			st.TLS.Enabled = true
			st.TLS.Reality = singbox.RealitySettings{Enabled: true, PublicKey: p.PBK}
			for _, value := range strings.Split(p.SID, ",") {
				if value = strings.TrimSpace(value); value != "" {
					st.TLS.Reality.ShortID = append(st.TLS.Reality.ShortID, value)
				}
			}
		case "tls":
			st.TLS.Enabled = true
		}
	}
	buildTransport := func() {
		transport := strings.ToLower(strings.TrimSpace(p.Transport))
		if transport == "" {
			transport = strings.ToLower(strings.TrimSpace(p.Network))
		}
		switch transport {
		case "http-upgrade", "http_upgrade":
			transport = "httpupgrade"
		case "websocket":
			transport = "ws"
		}
		// Keep unsupported types visible to ValidateClientOutbound. Dropping
		// them here would silently turn a gRPC/HTTP/QUIC node into plain TCP.
		st.Transport.Type = transport
		if transport == "ws" || transport == "httpupgrade" {
			st.Transport.Path = p.Path
			st.Transport.MaxEarlyData = p.MaxEarlyData
			st.Transport.EarlyDataHeader = p.EarlyDataHeaderName
			if len(p.Headers) > 0 {
				for key, value := range p.Headers {
					st.Transport.SetHeaderValues(key, headerValues(value))
				}
			}
			if host := strings.TrimSpace(p.Host); host != "" {
				st.Transport.SetHeaderValues("Host", []string{host})
			}
		}
	}

	switch protocol {
	case "vless":
		u.UUID = p.UUID
		st.Flow = p.Flow
		st.PacketEncoding = p.PacketEncoding
		buildTLS()
		buildTransport()
	case "vmess":
		u.UUID = p.UUID
		st.VMessSecurity = p.VMessSecurity
		st.VMessAlterID = p.VMessAlterID
		buildTLS()
		buildTransport()
	case "trojan":
		u.Password = p.Password
		st.PacketEncoding = p.PacketEncoding
		buildTLS()
		buildTransport()
	case "anytls":
		u.Password = p.Password
		st.AnyTLSUDPOverStream = p.UDPOverStream
		buildTLS()
	case "shadowsocks":
		st.Method = p.Method
		if st.Method == "" {
			st.Method = "2022-blake3-aes-128-gcm"
		}
		st.SSServerPSK = p.Password
		st.SSPlugin = p.SSPlugin
		if st.SSPlugin == "" {
			st.SSPlugin = p.Plugin
		}
		st.SSPlugin = mergeSSPluginOptions(st.SSPlugin, p.SSPluginOpts)
	case "tuic":
		u.UUID = p.UUID
		u.Password = p.Password
		st.CongestionControl = p.Congestion
		if st.CongestionControl == "" {
			st.CongestionControl = p.CongestionController
		}
		st.TUICUDPRelayMode = p.UDPRelayMode
		if st.TUICUDPRelayMode != "" {
			st.TUICUDPRelayMode = st.TUICRelayModeValue()
		}
		st.ZeroRTTHandshake = p.ZeroRTTHandshake
		st.Heartbeat = strings.TrimSpace(p.Heartbeat)
		buildTLS()
	case "hysteria2", "hysteria":
		u.Password = p.Password
		st.ObfsType = p.ObfsType
		if st.ObfsType == "" && protocol == "hysteria2" {
			st.ObfsType = p.Obfs
		}
		st.ObfsPassword = p.ObfsPassword
		if st.ObfsPassword == "" && protocol == "hysteria" {
			st.ObfsPassword = p.Obfs
		}
		st.GeckoMinPacketSize = p.GeckoMinPacketSize
		st.GeckoMaxPacketSize = p.GeckoMaxPacketSize
		st.UpMbps = p.UpMbps
		st.DownMbps = p.DownMbps
		st.IgnoreClientBandwidth = p.IgnoreClientBandwidth
		buildTLS()
	case "snell":
		if p.Version == 0 {
			p.Version = 5
		}
		st.SnellVersion = p.Version
		st.SnellPSK = p.PSK
		if st.SnellPSK == "" {
			st.SnellPSK = p.Password
		}
		st.SnellReuse = p.Reuse
		st.SnellNetwork = strings.ToLower(strings.TrimSpace(p.Network))
		st.SnellObfsMode = p.ObfsMode
		if st.SnellObfsMode == "" {
			st.SnellObfsMode = p.Obfs
		}
		st.SnellObfsHost = strings.TrimSpace(p.ObfsHost)
		if st.SnellObfsHost == "" {
			st.SnellObfsHost = strings.TrimSpace(p.ObfsHostDash)
		}
		st.SnellMode = p.Mode
	case "ssh":
		st.Username = p.Username
		st.Password = p.Password
	case "wireguard":
		st.WGPrivateKey = strings.TrimSpace(p.PrivateKey)
		if st.WGPrivateKey == "" {
			st.WGPrivateKey = strings.TrimSpace(p.PrivateKeyDash)
		}
		st.WGPublicKey = strings.TrimSpace(p.PublicKey)
		if st.WGPublicKey == "" {
			st.WGPublicKey = strings.TrimSpace(p.PublicKeyDash)
		}
		st.WGPreSharedKey = strings.TrimSpace(p.PreSharedKey)
		if st.WGPreSharedKey == "" {
			st.WGPreSharedKey = strings.TrimSpace(p.PreSharedKeyDash)
		}
		st.WGIP = strings.TrimSpace(p.IP)
		st.WGIPv6 = strings.TrimSpace(p.IPv6)
		allowed := p.AllowedIPs
		if allowed == nil {
			allowed = p.AllowedIPsDash
		}
		if allowed != nil {
			st.WGAllowedIPs = stringListParam(allowed)
		}
		if len(st.WGAllowedIPs) == 0 {
			st.WGAllowedIPs = []string{"0.0.0.0/0"}
		}
		if p.DNS != nil {
			st.WGDNS = stringListParam(p.DNS)
		}
		st.WGMTU = p.MTU
		st.WGPersistentKeepalive = p.PersistentKeepalive
		if st.WGPersistentKeepalive == nil {
			st.WGPersistentKeepalive = p.PersistentKeepaliveD
		}
		st.WGDialerProxy = strings.TrimSpace(p.DialerProxy)
		if st.WGDialerProxy == "" {
			st.WGDialerProxy = strings.TrimSpace(p.DialerProxyDash)
		}
		st.WGRemoteDNSResolve = p.RemoteDNSResolve
		if st.WGRemoteDNSResolve == nil {
			st.WGRemoteDNSResolve = p.RemoteDNSResolveDash
		}
		switch v := p.Reserved.(type) {
		case []any:
			bytes := make([]int, 0, len(v))
			for _, item := range v {
				if num, ok := item.(float64); ok && num >= 0 && num <= 255 {
					bytes = append(bytes, int(num))
				} else {
					return node{}, false
				}
			}
			st.WGReservedBytes = bytes
		case string:
			v = strings.TrimSpace(v)
			if v != "" {
				items := strings.Split(v, ",")
				bytes := make([]int, 0, len(items))
				allInt := true
				for _, item := range items {
					item = strings.TrimSpace(item)
					if item == "" {
						allInt = false
						break
					}
					n, err := strconv.Atoi(item)
					if err != nil || n < 0 || n > 255 {
						allInt = false
						break
					}
					bytes = append(bytes, n)
				}
				if allInt && len(bytes) > 0 {
					st.WGReservedBytes = bytes
				} else {
					st.WGReservedRaw = v
				}
			}
		}
	case "http":
		st.Username, st.Password = p.Username, p.Password
		st.HTTPPath = p.HTTPPath
		if len(p.HTTPHeaders) > 0 {
			st.HTTPHeaders = make(map[string][]string, len(p.HTTPHeaders))
			for key, value := range p.HTTPHeaders {
				st.HTTPHeaders[key] = headerValues(value)
			}
		}
		buildTLS()
	case "socks", "mixed":
		st.Username = p.Username
		st.Password = p.Password
	default:
		return node{}, false
	}
	return node{
		name:     name,
		server:   c.Address,
		port:     c.Port,
		typ:      protocol,
		region:   regionFromName(name),
		settings: st,
		user:     u,
		udp:      p.UDP,
	}, true
}

func headerValues(value any) []string {
	switch values := value.(type) {
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			out = append(out, fmt.Sprint(item))
		}
		return out
	case []string:
		return values
	case string:
		return []string{values}
	default:
		return []string{fmt.Sprint(value)}
	}
}

func stringListParam(value any) []string {
	switch values := value.(type) {
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(values))
		for _, item := range values {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, item := range strings.Split(values, ",") {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// mergeSSPluginOptions keeps Clash's split plugin/plugin-opts representation
// in the SIP002 string used by share links and the internal node model.
func mergeSSPluginOptions(plugin string, opts map[string]any) string {
	plugin = strings.TrimSpace(plugin)
	if plugin == "" || len(opts) == 0 {
		return plugin
	}
	keys := make([]string, 0, len(opts))
	for key := range opts {
		if key = strings.TrimSpace(key); key != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	parts := []string{plugin}
	for _, key := range keys {
		value := strings.TrimSpace(fmt.Sprint(opts[key]))
		if value != "" {
			parts = append(parts, key+"="+value)
		}
	}
	return strings.Join(parts, ";")
}

func splitSSPluginOptions(plugin string) (string, map[string]any) {
	parts := strings.Split(plugin, ";")
	name := strings.TrimSpace(parts[0])
	opts := map[string]any{}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(value) {
		case "true":
			opts[key] = true
		case "false":
			opts[key] = false
		default:
			opts[key] = value
		}
	}
	return name, opts
}

// regionFromName extracts an uppercase two-letter region code from a node
// name using the shared region detector (falling back to "" when unknown).
func regionFromName(name string) string {
	return region.DetectCountryCode(name)
}

// nameServerNodes names the panel-managed nodes one server contributes to a
// node list. A server's only node is named after the server alone; the protocol
// (or a custom inbound tag) is appended only when the same server contributes
// multiple distinct inbounds, and v4/v6 suffixes are added when an inbound has
// an IPv6 endpoint assignment.
func nameServerNodes(serverName string, nodes []node) {
	serverName = strings.TrimSpace(serverName)
	distinctInbounds := 0
	seenInbound := make(map[uint]bool, len(nodes))
	hasIPv6ByInbound := make(map[uint]bool, len(nodes))
	for i := range nodes {
		id := nodes[i].orderID
		if id == 0 {
			distinctInbounds++
		} else if !seenInbound[id] {
			seenInbound[id] = true
			distinctInbounds++
		}
		if nodes[i].orderType == userNodeTypeManagedIPv6 {
			hasIPv6ByInbound[id] = true
		}
	}
	for i := range nodes {
		n := &nodes[i]
		var base string
		if distinctInbounds == 1 && serverName != "" {
			base = serverName
		} else {
			base = formatNodeDisplayName(serverName, n.tag, n.typ)
		}
		if !hasIPv6ByInbound[n.orderID] {
			n.name = base
			continue
		}
		stack := "v4"
		if n.orderType == userNodeTypeManagedIPv6 {
			stack = "v6"
		}
		if distinctInbounds == 1 && serverName != "" {
			n.name = base + " - " + stack
		} else {
			n.name = fmt.Sprintf("%s (%s)", base, stack)
		}
	}
}

func formatNodeDisplayName(serverName, tag, typ string) string {
	prefix := typ + "-"
	if strings.HasPrefix(tag, prefix) && len(tag) == len(prefix)+6 {
		return fmt.Sprintf("%s - %s", serverName, formatProtocolDisplayName(typ))
	}
	return fmt.Sprintf("%s - %s", serverName, tag)
}

func buildInboundNodeSettings(user *model.User, ib model.Inbound) (singbox.InboundSettings, singbox.ProxyUser, bool, error) {
	var st singbox.InboundSettings
	if len(ib.Settings) > 0 {
		_ = json.Unmarshal(ib.Settings, &st)
	}
	if err := st.ValidateMultiUser(string(ib.Type)); err != nil {
		return st, singbox.ProxyUser{}, false, fmt.Errorf("inbound %q settings: %w", ib.Tag, err)
	}
	var identity singbox.ProxyUser
	if st.UseMultiUser(string(ib.Type)) {
		if user == nil {
			return st, singbox.ProxyUser{}, false, nil
		}
		st.SingleUser = false
		identity = proxyIdentity(user, ib.ID)
	} else {
		st.MultiUser = false
		st.SingleUser = true
		identity = st.SingleUserIdentity()
	}
	return st, identity, true, nil
}

func applyForwardTLSServerName(st *singbox.InboundSettings, targetHost string) {
	if !nodeTLSOn(*st) || st.TLS.Reality.Enabled || st.TLS.SelfSigned || st.TLS.ServerName != "" || st.TLS.ACMEDomain != "" {
		return
	}
	targetHost = strings.TrimSpace(targetHost)
	if targetHost != "" {
		st.TLS.ServerName = targetHost
	}
}

// applyIPv6TLSServerName preserves domain certificate verification when clients
// dial an IPv6 literal for a TLS inbound whose certificate covers the server's
// primary domain and no explicit SNI was configured.
func applyIPv6TLSServerName(st *singbox.InboundSettings, primaryHost, ipv6Host string) {
	if _, err := netip.ParseAddr(strings.TrimSpace(ipv6Host)); err != nil {
		return
	}
	primaryHost = strings.TrimSpace(primaryHost)
	if primaryHost == "" {
		return
	}
	if _, err := netip.ParseAddr(primaryHost); err == nil {
		return
	}
	applyForwardTLSServerName(st, primaryHost)
}

func buildForwardedNodes(db *gorm.DB, relaySrv *model.Server, relayHost string, forwards []model.PortForward, user *model.User, onlyAssigned bool) ([]node, error) {
	targets, err := loadForwardTargets(db, forwards)
	if err != nil {
		return nil, err
	}
	return targets.build(relaySrv, relayHost, forwards, user, onlyAssigned)
}

type forwardTargets struct {
	inbounds map[uint]model.Inbound
	servers  map[uint]model.Server
}

func loadForwardTargets(db *gorm.DB, forwards []model.PortForward) (forwardTargets, error) {
	inboundIDs := make([]uint, 0, len(forwards))
	for _, f := range forwards {
		if f.Enabled && f.TargetType == model.ForwardTargetInbound && f.TargetInboundID > 0 {
			inboundIDs = append(inboundIDs, f.TargetInboundID)
		}
	}
	inboundIDs = normalizedIDs(inboundIDs)
	if len(inboundIDs) == 0 {
		return forwardTargets{}, nil
	}
	var targetInbounds []model.Inbound
	if err := db.Where("id IN ? AND enabled = ?", inboundIDs, true).Find(&targetInbounds).Error; err != nil {
		return forwardTargets{}, err
	}
	inboundByID := make(map[uint]model.Inbound, len(targetInbounds))
	targetServerIDs := make([]uint, 0, len(targetInbounds))
	for _, ib := range targetInbounds {
		inboundByID[ib.ID] = ib
		targetServerIDs = append(targetServerIDs, ib.ServerID)
	}
	targetServerIDs = normalizedIDs(targetServerIDs)
	serverByID := make(map[uint]model.Server, len(targetServerIDs))
	if len(targetServerIDs) > 0 {
		var targetServers []model.Server
		if err := db.Select("id", "name", "address", "public_ip", "region").Where("id IN ?", targetServerIDs).Find(&targetServers).Error; err != nil {
			return forwardTargets{}, err
		}
		for _, s := range targetServers {
			serverByID[s.ID] = s
		}
	}

	return forwardTargets{inbounds: inboundByID, servers: serverByID}, nil
}

// Naming and duplicate detection remain local to each relay.
func (targets forwardTargets) build(relaySrv *model.Server, relayHost string, forwards []model.PortForward, user *model.User, onlyAssigned bool) ([]node, error) {
	type forwardedMeta struct {
		node             node
		targetServerName string
		targetInboundTag string
		listenPort       int
	}
	var built []forwardedMeta
	targetNameCounts := make(map[string]int)
	relayName := strings.TrimSpace(relaySrv.Name)
	for _, f := range forwards {
		if !f.Enabled || f.TargetType != model.ForwardTargetInbound || f.TargetInboundID == 0 {
			continue
		}
		if onlyAssigned && (user == nil || !user.HasForward(f.ID)) {
			continue
		}
		targetIb, ok := targets.inbounds[f.TargetInboundID]
		if !ok || !targetIb.Enabled {
			continue
		}
		targetSrv, ok := targets.servers[targetIb.ServerID]
		if !ok {
			continue
		}
		st, identity, hasCred, err := buildInboundNodeSettings(user, targetIb)
		if err != nil {
			return nil, err
		}
		if !hasCred {
			continue
		}
		if st.UseMultiUser(string(targetIb.Type)) && (user == nil || !user.HasForward(f.ID)) {
			continue
		}
		targetHost := targetSrv.Address
		if targetHost == "" {
			targetHost = targetSrv.PublicIP
		}
		if normalized, normErr := normalizeNodeAddress(targetHost); normErr == nil && normalized != "" {
			targetHost = normalized
		}
		applyForwardTLSServerName(&st, targetHost)

		targetName := strings.TrimSpace(targetSrv.Name)
		if targetName == "" {
			targetName = strings.TrimSpace(targetHost)
		}
		targetNameCounts[targetName]++
		built = append(built, forwardedMeta{
			node: node{
				orderType: userNodeTypeForward,
				orderID:   f.ID,
				tag:       f.Tag,
				server:    relayHost,
				port:      f.ListenPort,
				typ:       string(targetIb.Type),
				region:    relaySrv.Region,
				settings:  st,
				user:      identity,
			},
			targetServerName: targetName,
			targetInboundTag: targetIb.Tag,
			listenPort:       f.ListenPort,
		})
	}

	out := make([]node, 0, len(built))
	for _, item := range built {
		n := item.node
		base := relayName
		if item.targetServerName != "" {
			if base != "" {
				base = fmt.Sprintf("%s -> %s", base, item.targetServerName)
			} else {
				base = item.targetServerName
			}
		} else if base == "" {
			base = n.tag
		}
		if targetNameCounts[item.targetServerName] > 1 {
			n.name = fmt.Sprintf("%s (%s :%d)", base, item.targetInboundTag, item.listenPort)
		} else {
			n.name = base
		}
		out = append(out, n)
	}
	return out, nil
}

func formatProtocolDisplayName(typ string) string {
	switch typ {
	case "shadowsocks":
		return "Shadowsocks"
	case "socks":
		return "SOCKS5"
	case "http":
		return "HTTP"
	case "vless":
		return "VLESS"
	case "vmess":
		return "VMess"
	case "trojan":
		return "Trojan"
	case "hysteria2":
		return "Hysteria2"
	case "hysteria":
		return "Hysteria"
	case "mixed":
		return "Mixed"
	case "tuic":
		return "TUIC"
	case "anytls":
		return "AnyTLS"
	case "snell":
		return "Snell"
	case "wireguard":
		return "WireGuard"
	case "ssh":
		return "SSH"
	default:
		return strings.ToUpper(typ)
	}
}

func (n node) getUserIdentity() singbox.ProxyUser {
	identity := n.user
	if identity.Name == "" && identity.Username == "" && identity.UUID == "" && identity.Password == "" {
		identity = n.settings.SingleUserIdentity()
	}
	return identity
}

func (n node) clientNode() singbox.ClientNode {
	return singbox.ClientNode{
		Name:       n.name,
		Server:     n.server,
		ServerPort: n.port,
		Type:       n.typ,
		Settings:   n.settings,
		User:       n.getUserIdentity(),
		UDP:        n.udp,
	}
}

// writeLinks emits one share URI per line (Shadowrocket and friends accept
// plain text; base64 only makes the output unreadable).
func (a *App) writeLinks(c *gin.Context, nodes []node) {
	var lines []string
	for _, n := range nodes {
		link, err := singbox.BuildShareLink(n.clientNode())
		if err == nil {
			lines = append(lines, link)
		}
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(strings.Join(lines, "\n")+"\n"))
}

func (a *App) writeSingbox(c *gin.Context, nodes []node) {
	var outbounds []json.RawMessage
	var tags []string
	seen := map[string]int{"auto": 1, "proxy": 1, "direct": 1}
	for _, n := range nodes {
		cn := n.clientNode()
		cn.Name = uniqueName(seen, cn.Name)
		ob, err := singbox.BuildClientOutbound(cn)
		if err != nil {
			continue
		}
		outbounds = append(outbounds, ob)
		tags = append(tags, cn.Name)
	}

	// With no renderable node, emitting the selector/urltest groups would give
	// sing-box an empty (null) member list and the whole profile fails to load.
	all := []any{}
	final := "direct"
	if len(tags) > 0 {
		all = append(all,
			map[string]any{"type": "selector", "tag": "proxy", "outbounds": append([]string{"auto"}, tags...)},
			map[string]any{"type": "urltest", "tag": "auto", "outbounds": tags,
				"url": "https://www.gstatic.com/generate_204", "interval": "5m"},
		)
		final = "proxy"
	}
	for _, ob := range outbounds {
		all = append(all, ob)
	}
	all = append(all, map[string]any{"type": "direct", "tag": "direct"})

	cfg := map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []map[string]any{
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": all,
		"route": map[string]any{
			"final":                 final,
			"auto_detect_interface": true,
		},
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	c.Data(http.StatusOK, "application/json; charset=utf-8", data)
}

func isTruthyQuery(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func (a *App) writeClashNodes(c *gin.Context, nodes []node) {
	proxies, _ := clashProxies(nodes)
	// Only the proxies array: rules/groups belong to the user's own config.
	data, _ := marshalClashProxiesYAML(proxies)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/yaml; charset=utf-8", data)
}

func (a *App) writeClashProfile(c *gin.Context, nodes []node) {
	var configParam string
	if c != nil && c.Request != nil {
		for _, key := range []string{"config", "profile", "template"} {
			if v := strings.TrimSpace(c.Query(key)); v != "" {
				configParam = v
				break
			}
		}
	}
	if configParam == "" || a == nil || a.db == nil {
		a.writeClashNodes(c, nodes)
		return
	}

	id, err := strconv.ParseUint(configParam, 10, 64)
	if err != nil || id == 0 {
		a.writeClashNodes(c, nodes)
		return
	}

	var row model.ClashProfile
	if err := a.db.First(&row, uint(id)).Error; err != nil {
		a.writeClashNodes(c, nodes)
		return
	}

	dto := clashProfileToDTO(row)
	proxies, _ := clashProxies(nodes)
	res, err := clashrender.Render(clashrender.RenderInput{
		Proxies:      proxies,
		TemplateYAML: dto.TemplateYAML,
		Routing:      dto.Routing,
		OverrideYAML: dto.OverrideYAML,
		Options:      dto.Options,
	})
	if err != nil {
		log.Printf("clash subscription render failed (profile=%d): %v", row.ID, err)
		a.writeClashNodes(c, nodes)
		return
	}

	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/yaml; charset=utf-8", []byte(res.YAML))
}

// writeShadowrocket emits the YAML proxy list understood by Shadowrocket.
// Shadowrocket supports Snell as a structured proxy, while Snell has no
// portable share URI. Keep this format separate from the default URI output.
func (a *App) writeShadowrocket(c *gin.Context, nodes []node) {
	proxies, _ := shadowrocketProxies(nodes)
	data, _ := marshalClashProxiesYAML(proxies)
	c.Data(http.StatusOK, "text/yaml; charset=utf-8", data)
}

var clashProxyLeadingKeys = []string{
	"type",
	"name",
	"server",
	"port",
	"username",
	"uuid",
	"password",
	"psk",
	"auth-str",
	"version",
}

var clashProxyTrailingKeys = []string{
	"client-fingerprint",
	"tls",
	"skip-cert-verify",
	"udp",
}

// marshalClashProxiesYAML keeps the human-facing Clash fields in a stable,
// conventional order and emits names as native Unicode so flag emoji remain
// readable. MapSlice provides ordering directly without inspecting names.
func marshalClashProxiesYAML(proxies []map[string]any) ([]byte, error) {
	ordered := make([]yaml.MapSlice, 0, len(proxies))
	for _, proxy := range proxies {
		ordered = append(ordered, orderedClashProxyMap(proxy))
	}
	doc := yaml.MapSlice{{Key: "proxies", Value: ordered}}
	return yaml.MarshalWithOptions(doc, yaml.IndentSequence(true))
}

func orderedClashProxyMap(proxy map[string]any) yaml.MapSlice {
	ordered := make(yaml.MapSlice, 0, len(proxy))
	written := make(map[string]struct{}, len(proxy))
	appendKey := func(key string) {
		value, ok := proxy[key]
		if !ok {
			return
		}
		ordered = append(ordered, yaml.MapItem{Key: key, Value: value})
		written[key] = struct{}{}
	}

	for _, key := range clashProxyLeadingKeys {
		appendKey(key)
	}

	middleKeys := make([]string, 0, len(proxy))
	for key := range proxy {
		if _, ok := written[key]; ok {
			continue
		}
		if clashProxyKeyListed(clashProxyTrailingKeys, key) {
			continue
		}
		middleKeys = append(middleKeys, key)
	}
	sort.Strings(middleKeys)
	for _, key := range middleKeys {
		appendKey(key)
	}

	for _, key := range clashProxyTrailingKeys {
		appendKey(key)
	}
	return ordered
}

func clashProxyKeyListed(keys []string, target string) bool {
	for _, key := range keys {
		if key == target {
			return true
		}
	}
	return false
}

func clashProxies(nodes []node) (proxies []map[string]any, names []string) {
	seen := map[string]int{}
	for _, n := range nodes {
		p := clashProxy(n, seen)
		if p == nil {
			continue
		}
		proxies = append(proxies, p)
		names = append(names, p["name"].(string))
	}
	return proxies, names
}

func shadowrocketProxies(nodes []node) (proxies []map[string]any, names []string) {
	seen := map[string]int{}
	for _, n := range nodes {
		p := clashProxy(n, seen)
		if p == nil {
			continue
		}
		// Shadowrocket supports Snell v6's mode field. It is intentionally
		// added here instead of clashProxy so the regular Clash output keeps
		// its existing protocol compatibility contract.
		if n.typ == "snell" && n.settings.SnellVersion == 6 && n.settings.SnellMode != "" && n.settings.SnellMode != "default" {
			p["mode"] = n.settings.SnellMode
		}
		proxies = append(proxies, p)
		names = append(names, p["name"].(string))
	}
	return proxies, names
}

func clashProxy(n node, seen map[string]int) map[string]any {
	name := uniqueName(seen, n.name)
	st := n.settings
	u := n.getUserIdentity()
	tlsOn := nodeTLSOn(st)
	sni := sniOf(st, n.server)
	net := "tcp"
	switch st.Transport.Type {
	case "ws":
		net = "ws"
	case "httpupgrade":
		net = "http-upgrade"
	}
	trOpts := func() map[string]any {
		o := map[string]any{}
		if st.Transport.Path != "" {
			o["path"] = st.Transport.Path
		}
		headers := map[string]any{}
		for key, values := range st.Transport.HeaderValuesMap() {
			if len(values) > 0 && !strings.EqualFold(key, "host") {
				headers[key] = values[0]
			}
		}
		if h := st.Transport.Host(); h != "" {
			headers["Host"] = h
		}
		if len(headers) > 0 {
			o["headers"] = headers
		}
		if st.Transport.MaxEarlyData > 0 {
			o["max-early-data"] = st.Transport.MaxEarlyData
			if st.Transport.EarlyDataHeader != "" {
				o["early-data-header-name"] = st.Transport.EarlyDataHeader
			}
		}
		return o
	}
	fp := st.TLS.Fingerprint
	if fp == "" {
		fp = "chrome"
	}

	base := map[string]any{"name": name, "server": n.server, "port": n.port}
	switch n.typ {
	case "vless":
		base["type"] = "vless"
		base["uuid"] = u.UUID
		base["network"] = net
		base["udp"] = n.udpEnabled()
		if st.Flow != "" {
			base["flow"] = st.Flow
		}
		if tlsOn {
			base["tls"] = true
			base["servername"] = sni
			base["client-fingerprint"] = fp
			if len(st.TLS.ALPN) > 0 {
				base["alpn"] = st.TLS.ALPN
			}
			if st.TLS.Reality.Enabled {
				base["reality-opts"] = map[string]any{"public-key": st.TLS.Reality.PublicKey, "short-id": firstOf(st.TLS.Reality.ShortID)}
			}
			if st.TLS.ClientInsecure() {
				base["skip-cert-verify"] = true
			}
		}
		if net == "ws" {
			base["ws-opts"] = trOpts()
		} else if net == "http-upgrade" {
			base["http-upgrade-opts"] = trOpts()
		}
	case "vmess":
		base["type"] = "vmess"
		base["uuid"] = u.UUID
		base["alterId"] = st.VMessAlterID
		base["cipher"] = st.VMessSecurityValue()
		base["network"] = net
		base["udp"] = n.udpEnabled()
		if tlsOn {
			base["tls"] = true
			base["servername"] = sni
			base["client-fingerprint"] = fp
			if len(st.TLS.ALPN) > 0 {
				base["alpn"] = st.TLS.ALPN
			}
			if st.TLS.Reality.Enabled {
				base["reality-opts"] = map[string]any{"public-key": st.TLS.Reality.PublicKey, "short-id": firstOf(st.TLS.Reality.ShortID)}
			}
			if st.TLS.ClientInsecure() {
				base["skip-cert-verify"] = true
			}
		}
		if net == "ws" {
			base["ws-opts"] = trOpts()
		} else if net == "http-upgrade" {
			base["http-upgrade-opts"] = trOpts()
		}
	case "trojan":
		base["type"] = "trojan"
		base["password"] = u.Password
		base["sni"] = sni
		base["udp"] = n.udpEnabled()
		// Trojan always runs TLS on TCP, so carry the uTLS fingerprint like the
		// other TCP protocols (vless/vmess/anytls).
		base["client-fingerprint"] = fp
		if len(st.TLS.ALPN) > 0 {
			base["alpn"] = st.TLS.ALPN
		}
		if st.TLS.ClientInsecure() {
			base["skip-cert-verify"] = true
		}
		if net == "ws" {
			base["network"] = "ws"
			base["ws-opts"] = trOpts()
		} else if net == "http-upgrade" {
			base["network"] = "http-upgrade"
			base["http-upgrade-opts"] = trOpts()
		}
	case "shadowsocks":
		base["type"] = "ss"
		base["cipher"] = st.Method
		base["password"] = singbox.SSClientPassword(st, u.Password)
		if st.SSPlugin != "" {
			plugin, opts := splitSSPluginOptions(st.SSPlugin)
			if plugin == "obfs-local" {
				plugin = "obfs"
			}
			base["plugin"] = plugin
			if len(opts) > 0 {
				base["plugin-opts"] = opts
			}
		}
		base["udp"] = n.udpEnabled()
	case "socks":
		base["type"] = "socks5"
		if st.Username != "" {
			base["username"] = st.Username
		}
		if st.Password != "" {
			base["password"] = st.Password
		}
		base["udp"] = n.udpEnabled()
	case "http":
		base["type"] = "http"
		if st.Username != "" {
			base["username"] = st.Username
		}
		if st.Password != "" {
			base["password"] = st.Password
		}
		if st.HTTPPath != "" {
			// Clash HTTP proxies have no CONNECT path option.
			return nil
		}
		headers := map[string]any{}
		hasAuthorization := false
		for key, values := range st.HTTPHeaders {
			if len(values) == 1 {
				headers[key] = values[0]
				hasAuthorization = hasAuthorization || strings.EqualFold(key, "Proxy-Authorization")
			} else if len(values) > 1 {
				// Mihomo HTTP headers are map[string]string. Keep repeated
				// headers in sing-box instead of emitting an invalid YAML proxy.
				return nil
			}
		}
		if !hasAuthorization && (st.Username == "") != (st.Password == "") {
			// Mihomo only creates Basic auth when both fields are nonempty.
			// An explicit header keeps one-sided credentials from becoming anonymous.
			headers["Proxy-Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(st.Username+":"+st.Password))
		}
		if len(headers) > 0 {
			base["headers"] = headers
		}
		if tlsOn {
			base["tls"] = true
			base["sni"] = sni
			if st.TLS.ClientInsecure() {
				base["skip-cert-verify"] = true
			}
			if len(st.TLS.ALPN) > 0 {
				base["alpn"] = st.TLS.ALPN
			}
			if st.TLS.Fingerprint != "" {
				base["client-fingerprint"] = st.TLS.Fingerprint
			}
		}
	case "mixed": // Clash has no mixed type; clients dial it as SOCKS5
		base["type"] = "socks5"
		if u.Username == "" {
			u.Username = st.Username
		}
		if u.Password == "" {
			u.Password = st.Password
		}
		if u.Username != "" {
			base["username"] = u.Username
		}
		if u.Password != "" {
			base["password"] = u.Password
		}
		base["udp"] = n.udpEnabled()
	case "hysteria2":
		base["type"] = "hysteria2"
		base["password"] = u.Password
		base["sni"] = sni
		if len(st.TLS.ALPN) > 0 {
			base["alpn"] = st.TLS.ALPN
		}
		if st.ObfsPassword != "" {
			obfsType := st.ObfsType
			if obfsType == "" {
				obfsType = "salamander"
			}
			base["obfs"] = obfsType
			base["obfs-password"] = st.ObfsPassword
			if obfsType == "gecko" {
				base["obfs-opts"] = map[string]any{
					"min-packet-size": st.GeckoMinPacketSize,
					"max-packet-size": st.GeckoMaxPacketSize,
				}
			}
		}
		if st.UpMbps > 0 {
			base["up"] = fmt.Sprintf("%d Mbps", st.UpMbps)
		}
		if st.DownMbps > 0 {
			base["down"] = fmt.Sprintf("%d Mbps", st.DownMbps)
		}
		if st.TLS.ClientInsecure() {
			base["skip-cert-verify"] = true
		}
	case "snell":
		// Snell is Surge's native protocol; mihomo supports it too.
		base["type"] = "snell"
		base["psk"] = singbox.SnellClientPSK(st, u.Password)
		if st.SnellVersion > 0 {
			base["version"] = st.SnellVersion
		}
		if st.SnellObfsMode != "" && st.SnellObfsMode != "none" {
			obfsOpts := map[string]any{"mode": st.SnellObfsMode}
			if st.SnellObfsHost != "" {
				obfsOpts["host"] = st.SnellObfsHost
			}
			base["obfs-opts"] = obfsOpts
		}
		base["udp"] = n.udpEnabled()
	case "ssh":
		base["type"] = "ssh"
		username := st.Username
		if username == "" {
			username = u.Username
		}
		password := st.Password
		if password == "" {
			password = u.Password
		}
		if username != "" {
			base["username"] = username
		}
		if password != "" {
			base["password"] = password
		}
	case "wireguard":
		base["type"] = "wireguard"
		if st.WGIP != "" {
			base["ip"] = st.WGIP
		}
		if st.WGIPv6 != "" {
			base["ipv6"] = st.WGIPv6
		}
		if st.WGPrivateKey != "" {
			base["private-key"] = st.WGPrivateKey
		}
		if st.WGPublicKey != "" {
			base["public-key"] = st.WGPublicKey
		}
		if len(st.WGAllowedIPs) > 0 {
			base["allowed-ips"] = st.WGAllowedIPs
		} else {
			base["allowed-ips"] = []string{"0.0.0.0/0"}
		}
		if st.WGPreSharedKey != "" {
			base["pre-shared-key"] = st.WGPreSharedKey
		}
		if len(st.WGReservedBytes) > 0 {
			base["reserved"] = st.WGReservedBytes
		} else if st.WGReservedRaw != "" {
			base["reserved"] = st.WGReservedRaw
		}
		if st.WGPersistentKeepalive != nil {
			base["persistent-keepalive"] = *st.WGPersistentKeepalive
		}
		if st.WGMTU > 0 {
			base["mtu"] = st.WGMTU
		}
		if st.WGDialerProxy != "" {
			base["dialer-proxy"] = st.WGDialerProxy
		}
		if st.WGRemoteDNSResolve != nil {
			base["remote-dns-resolve"] = *st.WGRemoteDNSResolve
		}
		if len(st.WGDNS) > 0 {
			base["dns"] = st.WGDNS
		}
		base["udp"] = n.udpEnabled()
	case "anytls":
		base["type"] = "anytls"
		base["password"] = u.Password
		base["sni"] = sni
		base["udp"] = n.udpEnabled()
		// AnyTLS runs TLS on TCP, so mirror vless/vmess and carry the uTLS
		// fingerprint; mihomo honours client-fingerprint for anytls too.
		base["client-fingerprint"] = fp
		if len(st.TLS.ALPN) > 0 {
			base["alpn"] = st.TLS.ALPN
		}
		if st.TLS.ClientInsecure() {
			base["skip-cert-verify"] = true
		}
	case "hysteria":
		base["type"] = "hysteria"
		base["auth-str"] = u.Password
		base["sni"] = sni
		if st.UpMbps > 0 {
			base["up"] = fmt.Sprintf("%d Mbps", st.UpMbps)
		}
		if st.DownMbps > 0 {
			base["down"] = fmt.Sprintf("%d Mbps", st.DownMbps)
		}
		if st.ObfsPassword != "" {
			base["obfs"] = st.ObfsPassword
		}
		if st.TLS.ClientInsecure() {
			base["skip-cert-verify"] = true
		}
	case "tuic":
		base["type"] = "tuic"
		base["uuid"] = u.UUID
		base["password"] = u.Password
		cc := st.CongestionControl
		if cc == "" {
			cc = "cubic"
		}
		base["congestion-controller"] = cc
		base["udp-relay-mode"] = st.TUICRelayModeValue()
		if base["udp-relay-mode"] == "" {
			base["udp-relay-mode"] = "native"
		}
		base["sni"] = sni
		base["reduce-rtt"] = st.ZeroRTTHandshake
		if d, err := time.ParseDuration(st.TUICHeartbeatValue()); err == nil {
			base["heartbeat-interval"] = d.Milliseconds()
		}
		if len(st.TLS.ALPN) > 0 {
			base["alpn"] = st.TLS.ALPN
		}
		if st.TLS.ClientInsecure() {
			base["skip-cert-verify"] = true
		}
	default:
		return nil
	}
	return base
}

func uniqueName(seen map[string]int, name string) string {
	if seen[name] == 0 {
		seen[name] = 1
		return name
	}
	for n := seen[name] + 1; ; n++ {
		candidate := fmt.Sprintf("%s-%d", name, n)
		if seen[candidate] == 0 {
			seen[name] = n
			seen[candidate] = 1
			return candidate
		}
	}
}

func firstOf(s []string) string {
	if len(s) > 0 {
		return s[0]
	}
	return ""
}

func nodeTLSOn(st singbox.InboundSettings) bool {
	return st.TLS.Enabled || st.TLS.SelfSigned || st.TLS.ACMEDomain != "" || st.TLS.Reality.Enabled
}

func sniOf(st singbox.InboundSettings, server string) string {
	t := st.TLS
	if t.ServerName != "" {
		return t.ServerName
	}
	if t.Reality.Enabled {
		return t.Reality.HandshakeServer
	}
	if t.ACMEDomain != "" {
		return t.ACMEDomain
	}
	return server
}

func nodeParams(n node) map[string]string {
	st := n.settings
	u := n.getUserIdentity()
	p := map[string]string{"服务器": n.server, "端口": strconv.Itoa(n.port), "协议": n.typ}
	net := "tcp"
	switch st.Transport.Type {
	case "ws", "httpupgrade":
		net = st.Transport.Type
	}
	sni := sniOf(st, n.server)
	if nodeTLSOn(st) && st.TLS.ClientInsecure() {
		p["跳过证书验证"] = "true"
	}
	switch n.typ {
	case "vless":
		p["UUID"] = u.UUID
		if st.Flow != "" {
			p["Flow"] = st.Flow
		}
		p["传输"] = net
		if nodeTLSOn(st) {
			p["安全"] = "tls"
			p["SNI"] = sni
		} else {
			p["安全"] = "none"
		}
	case "vmess":
		p["UUID"] = u.UUID
		p["加密"] = st.VMessSecurityValue()
		p["AlterId"] = strconv.Itoa(st.VMessAlterID)
		p["传输"] = net
		if nodeTLSOn(st) {
			p["安全"] = "tls"
			p["SNI"] = sni
		}
		if len(st.TLS.ALPN) > 0 {
			p["ALPN"] = strings.Join(st.TLS.ALPN, ",")
		}
	case "trojan":
		p["密码"] = u.Password
		p["SNI"] = sni
		p["传输"] = net
		if len(st.TLS.ALPN) > 0 {
			p["ALPN"] = strings.Join(st.TLS.ALPN, ",")
		}
	case "shadowsocks":
		p["加密方式"] = st.Method
		p["密码"] = singbox.SSClientPassword(st, u.Password)
	case "http", "socks":
		if st.Username != "" {
			p["用户名"] = st.Username
		}
		if st.Password != "" {
			p["密码"] = st.Password
		}
		if st.Username == "" && st.Password == "" {
			p["认证"] = "无需认证"
		}
		if n.typ == "http" {
			p["安全"] = "none"
			if nodeTLSOn(st) {
				p["安全"] = "tls"
				p["SNI"] = sni
			}
			if st.HTTPPath != "" {
				p["Path"] = st.HTTPPath
			}
		}
	case "hysteria2":
		p["密码"] = u.Password
		p["SNI"] = sni
		if st.ObfsPassword != "" {
			obfsType := st.ObfsType
			if obfsType == "" {
				obfsType = "salamander"
			}
			p["Obfs"] = obfsType
			p["Obfs密码"] = st.ObfsPassword
		}
	case "tuic":
		p["UUID"] = u.UUID
		p["密码"] = u.Password
		cc := st.CongestionControl
		if cc == "" {
			cc = "cubic"
		}
		p["拥塞控制"] = cc
		p["认证超时"] = st.TUICAuthTimeoutValue()
		p["0-RTT"] = strconv.FormatBool(st.ZeroRTTHandshake)
		p["心跳间隔"] = st.TUICHeartbeatValue()
		p["SNI"] = sni
	case "anytls":
		p["密码"] = u.Password
		p["SNI"] = sni
	case "naive":
		p["用户名"] = u.Name
		p["密码"] = u.Password
		p["SNI"] = sni
	case "hysteria":
		p["认证"] = u.Password
		p["SNI"] = sni
		if st.UpMbps > 0 {
			p["上行"] = strconv.Itoa(st.UpMbps) + " Mbps"
		}
		if st.DownMbps > 0 {
			p["下行"] = strconv.Itoa(st.DownMbps) + " Mbps"
		}
		if st.ObfsPassword != "" {
			p["Obfs"] = st.ObfsPassword
		}
	case "shadowtls":
		ver := st.ShadowTLSVersion
		if ver == 0 {
			ver = 3
		}
		p["版本"] = "v" + strconv.Itoa(ver)
		if ver == 2 {
			p["密码"] = st.ShadowTLSPassword
		} else {
			p["密码"] = u.Password
		}
		p["握手域名"] = st.ShadowTLSHandshake
		if st.ShadowTLSHandshakePort > 0 {
			p["握手端口"] = strconv.Itoa(st.ShadowTLSHandshakePort)
		}
	case "snell":
		if st.SnellVersion > 0 {
			p["版本"] = "v" + strconv.Itoa(st.SnellVersion)
		}
		// Single-credential Snell authenticates with the PSK itself.
		p["PSK"] = singbox.SnellClientPSK(st, u.Password)
		if st.SnellObfsMode != "" && st.SnellObfsMode != "none" {
			p["混淆"] = st.SnellObfsMode
			if st.SnellObfsHost != "" {
				p["混淆域名"] = st.SnellObfsHost
			}
		}
		if st.SnellVersion == 6 && st.SnellMode != "" {
			p["模式"] = st.SnellMode
		}
	case "ssh":
		username := st.Username
		if username == "" {
			username = u.Username
		}
		password := st.Password
		if password == "" {
			password = u.Password
		}
		if username != "" {
			p["用户名"] = username
		}
		if password != "" {
			p["密码"] = password
		}
	case "wireguard":
		if st.WGIP != "" {
			p["IP"] = st.WGIP
		}
		if st.WGIPv6 != "" {
			p["IPv6"] = st.WGIPv6
		}
		if st.WGPublicKey != "" {
			p["公钥"] = st.WGPublicKey
		}
		if st.WGPrivateKey != "" {
			p["私钥"] = st.WGPrivateKey
		}
		if st.WGPreSharedKey != "" {
			p["预共享密钥"] = st.WGPreSharedKey
		}
		if len(st.WGAllowedIPs) > 0 {
			p["AllowedIPs"] = strings.Join(st.WGAllowedIPs, ",")
		}
		if len(st.WGDNS) > 0 {
			p["DNS"] = strings.Join(st.WGDNS, ",")
		}
		if st.WGMTU > 0 {
			p["MTU"] = strconv.Itoa(st.WGMTU)
		}
		if st.WGPersistentKeepalive != nil {
			p["Keepalive"] = strconv.Itoa(*st.WGPersistentKeepalive)
		}
		if st.WGDialerProxy != "" {
			p["前置节点"] = st.WGDialerProxy
		}
	}
	switch n.typ {
	case "vless", "vmess", "trojan":
		if net == "ws" || net == "httpupgrade" {
			p["Path"] = st.Transport.Path
			if host := st.Transport.Host(); host != "" {
				p["Host"] = host
			}
		}
		if st.TLS.Reality.Enabled {
			p["安全"] = "reality"
			p["SNI"] = sni
			p["PublicKey"] = st.TLS.Reality.PublicKey
			p["ShortID"] = firstOf(st.TLS.Reality.ShortID)
			p["指纹"] = st.TLS.Fingerprint
			if p["指纹"] == "" {
				p["指纹"] = "chrome"
			}
		}
	}
	return p
}

// writeSurge emits just the [Proxy] section; the user pastes/includes it into
// their own Surge profile.
func (a *App) writeSurge(c *gin.Context, nodes []node) {
	lines, _, skipped := surgeProxies(nodes)
	var b strings.Builder
	b.WriteString("[Proxy]\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	if len(skipped) > 0 {
		b.WriteString("# Surge 不支持以下节点，已跳过: " + strings.Join(skipped, ", ") + "\n")
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(b.String()))
}

func sanitizeSurgeName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	// Surge splits "name = type, ..." at the first '=', so an '=' inside the
	// name would shift the whole definition. Keep its look with U+FF1D.
	name = strings.ReplaceAll(name, "=", "＝")
	if name == "" {
		name = "node"
	}
	if strings.HasPrefix(name, "#") || strings.HasPrefix(name, ";") || strings.HasPrefix(name, "[") {
		name = "_" + name
	}
	return name
}

func surgeProxies(nodes []node) (lines, names, skipped []string) {
	seen := map[string]int{}
	for _, n := range nodes {
		name := uniqueName(seen, sanitizeSurgeName(n.name))
		line := surgeProxy(n, name)
		if line == "" {
			skipped = append(skipped, name)
			continue
		}
		lines = append(lines, line)
		names = append(names, name)
	}
	return lines, names, skipped
}

// surgeALPN renders the ALPN argument for Surge TLS policies. Returns an
// empty string when the node has no ALPN configured (Surge then uses its
// protocol default); multi-value lists are quoted per the Surge manual.
func surgeALPN(alpn []string) string {
	if len(alpn) == 0 {
		return ""
	}
	v := strings.Join(alpn, ",")
	if strings.Contains(v, ",") {
		v = `"` + v + `"`
	}
	return ", alpn=" + v
}

func surgeProxy(n node, name string) string {
	if n.typ == "shadowsocks" && n.settings.SSPlugin != "" {
		_, host, ok := surgeSSObfs(n.settings.SSPlugin)
		if !ok || strings.Contains(host, `"`) {
			return ""
		}
	}
	line := surgeProxyUnchecked(n, sanitizeSurgeName(name))
	if strings.IndexFunc(line, unicode.IsControl) >= 0 || surgeHasUnquotableValue(n) {
		return ""
	}
	return line
}

func surgeSSObfs(plugin string) (mode, host string, ok bool) {
	name, opts := singbox.ShadowsocksPluginFields(plugin)
	if name != "obfs-local" {
		return "", "", false
	}
	for _, part := range strings.Split(opts, ";") {
		key, value, found := strings.Cut(part, "=")
		if !found {
			return "", "", false
		}
		switch key {
		case "obfs":
			if mode != "" {
				return "", "", false
			}
			mode = value
		case "obfs-host":
			if host != "" {
				return "", "", false
			}
			host = value
		default:
			return "", "", false
		}
	}
	return mode, host, mode == "http" || mode == "tls"
}

// surgeValue renders one parameter value. Surge separates parameters with
// commas, so a value containing one (possible in third-party passwords or
// paths) is wrapped in double quotes, the form the manual uses for ALPN lists.
func surgeValue(v string) string {
	if strings.Contains(v, ",") {
		return `"` + v + `"`
	}
	return v
}

// surgeHasUnquotableValue reports a free-form value containing a double quote,
// which Surge's syntax cannot escape. Such a node is skipped (and reported)
// rather than emitted in a form Surge would mis-parse.
func surgeHasUnquotableValue(n node) bool {
	st := n.settings
	u := n.getUserIdentity()
	for _, v := range []string{
		n.server, st.Method, st.Username, st.Password, u.Password, u.UUID,
		st.ObfsPassword, st.Transport.Path, st.Transport.Host(), sniOf(st, n.server),
		singbox.SSClientPassword(st, u.Password), singbox.SnellClientPSK(st, u.Password),
	} {
		if strings.Contains(v, `"`) {
			return true
		}
	}
	return false
}

func surgeProxyUnchecked(n node, name string) string {
	st := n.settings
	u := n.getUserIdentity()
	sni := sniOf(st, n.server)
	switch n.typ {
	case "shadowsocks":
		pass := singbox.SSClientPassword(st, u.Password)
		line := fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=%s, udp-relay=%t",
			name, n.server, n.port, surgeValue(st.Method), surgeValue(pass), n.udpEnabled())
		if st.SSPlugin != "" {
			mode, host, _ := surgeSSObfs(st.SSPlugin)
			line += ", obfs=" + mode
			if host != "" {
				line += ", obfs-host=" + surgeValue(host)
			}
		}
		return line
	case "socks":
		line := fmt.Sprintf("%s = socks5, %s, %d", name, n.server, n.port)
		if st.Username != "" {
			line += ", username=" + surgeValue(st.Username)
		}
		if st.Password != "" {
			line += ", password=" + surgeValue(st.Password)
		}
		return fmt.Sprintf("%s, udp-relay=%t", line, n.udpEnabled())
	case "http":
		if st.HTTPPath != "" || len(st.HTTPHeaders) > 0 {
			return ""
		}
		typ := "http"
		if nodeTLSOn(st) {
			typ = "https"
		}
		line := fmt.Sprintf("%s = %s, %s, %d", name, typ, n.server, n.port)
		if st.Username != "" || st.Password != "" {
			username, password := surgeValue(st.Username), surgeValue(st.Password)
			if username == "" {
				username = `""`
			}
			if password == "" {
				password = `""`
			}
			line += ", username=" + username + ", password=" + password
		}
		if nodeTLSOn(st) {
			line += fmt.Sprintf(", sni=%s, skip-cert-verify=%t", surgeValue(sni), st.TLS.ClientInsecure())
			line += surgeALPN(st.TLS.ALPN)
		}
		return line
	case "trojan":
		line := fmt.Sprintf("%s = trojan, %s, %d, password=%s, tls=true, sni=%s, skip-cert-verify=%t",
			name, n.server, n.port, surgeValue(u.Password), surgeValue(sni), st.TLS.ClientInsecure())
		line += surgeALPN(st.TLS.ALPN)
		return fmt.Sprintf("%s, udp-relay=%t", line, n.udpEnabled())
	case "anytls":
		// Surge added AnyTLS support in iOS 5.17.0 / macOS 6.4.3; the shared TLS
		// parameters (sni, skip-cert-verify, alpn) apply from iOS 5.20.0+.
		line := fmt.Sprintf("%s = anytls, %s, %d, password=%s, sni=%s, skip-cert-verify=%t",
			name, n.server, n.port, surgeValue(u.Password), surgeValue(sni), st.TLS.ClientInsecure())
		line += surgeALPN(st.TLS.ALPN)
		return fmt.Sprintf("%s, udp-relay=%t", line, n.udpEnabled())
	case "vless":
		r := st.TLS.Reality
		if !r.Enabled || (st.Transport.Type != "" && st.Transport.Type != "tcp") ||
			u.UUID == "" || sni == "" || strings.TrimSpace(r.PublicKey) == "" {
			return ""
		}
		sid := firstOf(r.ShortID)
		if strings.ContainsAny(r.PublicKey+sid, `", `) || (st.Flow != "" && st.Flow != "xtls-rprx-vision" && st.Flow != "xtls-rprx-vision-udp443") {
			return ""
		}
		line := fmt.Sprintf("%s = vless, %s, %d, username=%s", name, n.server, n.port, surgeValue(u.UUID))
		if st.Flow != "" {
			line += ", flow=" + st.Flow
		}
		// Surge enables REALITY from the public key and uses XUDP by default.
		line += ", sni=" + surgeValue(sni) + ", reality-public-key=" + r.PublicKey
		if sid != "" {
			line += ", reality-short-id=" + sid
		}
		return line + surgeALPN(st.TLS.ALPN)
	case "vmess":
		if st.TLS.Reality.Enabled {
			return ""
		}
		line := fmt.Sprintf("%s = vmess, %s, %d, username=%s, vmess-aead=%t", name, n.server, n.port, surgeValue(u.UUID), st.VMessAlterID == 0)
		if nodeTLSOn(st) {
			line += fmt.Sprintf(", tls=true, sni=%s", surgeValue(sni))
			line += surgeALPN(st.TLS.ALPN)
			if st.TLS.ClientInsecure() {
				line += ", skip-cert-verify=true"
			}
		}
		if st.Transport.Type == "ws" {
			line += ", ws=true, ws-path=" + surgeValue(st.Transport.Path)
			if h := st.Transport.Host(); h != "" {
				line += ", ws-headers=" + surgeValue("Host:"+h)
			}
		}
		return fmt.Sprintf("%s, udp-relay=%t", line, n.udpEnabled())
	case "hysteria2":
		line := fmt.Sprintf("%s = hysteria2, %s, %d, password=%s, sni=%s", name, n.server, n.port, surgeValue(u.Password), surgeValue(sni))
		line += surgeALPN(st.TLS.ALPN)
		if st.DownMbps > 0 {
			line += fmt.Sprintf(", download-bandwidth=%d", st.DownMbps)
		}
		// Surge's Hysteria2 syntax has a dedicated Salamander field. Preserve
		// that field only for Salamander; Gecko is emitted by sing-box/Clash
		// formats and must not be mislabeled as Salamander here.
		if st.ObfsPassword != "" && (st.ObfsType == "" || st.ObfsType == "salamander") {
			line += ", salamander-password=" + surgeValue(st.ObfsPassword)
		}
		if st.TLS.ClientInsecure() {
			line += ", skip-cert-verify=true"
		}
		return line
	case "snell":
		// Surge's native protocol: name = snell, host, port, psk=…, version=…
		line := fmt.Sprintf("%s = snell, %s, %d, psk=%s", name, n.server, n.port,
			surgeValue(singbox.SnellClientPSK(st, u.Password)))
		if st.SnellVersion > 0 {
			line += fmt.Sprintf(", version=%d", st.SnellVersion)
		}
		if st.SnellVersion == 5 && st.SnellObfsMode != "" && st.SnellObfsMode != "none" {
			line += ", obfs=" + st.SnellObfsMode
		}
		return fmt.Sprintf("%s, udp-relay=%t", line, n.udpEnabled())
	case "tuic":
		// sing-box implements TUIC v5 (uuid + password). Surge distinguishes the
		// two wire versions with different keywords — `tuic` = v4 (single token)
		// and `tuic-v5` = v5 (uuid + password) — and the manual states they are
		// NOT interchangeable. Our servers are sing-box TUIC v5, so emit tuic-v5
		// with the v5 credential pair or the policy cannot authenticate.
		alpn := firstOf(st.TLS.ALPN)
		if alpn == "" {
			alpn = "h3"
		}
		line := fmt.Sprintf("%s = tuic-v5, %s, %d, uuid=%s, password=%s, sni=%s, alpn=%s",
			name, n.server, n.port, surgeValue(u.UUID), surgeValue(u.Password), surgeValue(sni), alpn)
		if st.TLS.ClientInsecure() {
			line += ", skip-cert-verify=true"
		}
		return line
	default:
		return ""
	}
}

// NodeFormatItem 代表单节点的三种配置格式，供前端逐行卡片渲染
type NodeFormatItem struct {
	Tag    string            `json:"tag"`
	Type   string            `json:"type"`
	Name   string            `json:"name"`
	Server string            `json:"server"`
	Port   int               `json:"port"`
	Params map[string]string `json:"params"`
	URI    string            `json:"uri"`
	Clash  string            `json:"clash"`
	Surge  string            `json:"surge"`
}

func buildNodeFormatItems(nodes []node) []NodeFormatItem {
	seenName := map[string]int{}
	seenClash := map[string]int{}

	var items []NodeFormatItem
	for _, n := range nodes {
		name := uniqueName(seenName, n.name)
		link, _ := singbox.BuildShareLink(n.clientNode())

		var clashStr string
		if p := clashProxy(n, seenClash); p != nil {
			d, _ := marshalClashProxiesYAML([]map[string]any{p})
			clashStr = string(d)
		}

		surgeStr := surgeProxy(n, name)

		items = append(items, NodeFormatItem{
			Tag:    n.tag,
			Type:   n.typ,
			Name:   name,
			Server: n.server,
			Port:   n.port,
			Params: nodeParams(n),
			URI:    link,
			Clash:  clashStr,
			Surge:  surgeStr,
		})
	}
	return items
}

// clashProxiesYAML 将 nodes 转为 Clash YAML proxies 块字符串，供管理员弹窗展示。
func clashProxiesYAML(nodes []node) string {
	proxies, _ := clashProxies(nodes)
	data, _ := marshalClashProxiesYAML(proxies)
	return string(data)
}

// surgeLines 将 nodes 转为 Surge [Proxy] 区块字符串，供管理员弹窗展示。
func surgeLines(nodes []node) string {
	lines, _, skipped := surgeProxies(nodes)
	var b strings.Builder
	b.WriteString("[Proxy]\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	if len(skipped) > 0 {
		b.WriteString("# Surge 不支持以下节点，已跳过: " + strings.Join(skipped, ", ") + "\n")
	}
	return b.String()
}
