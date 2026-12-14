package singbox

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ParseShareLink parses a standard share URI (vless://, vmess://, ss://,
// trojan://, hysteria2://, hysteria://, tuic://, anytls://, socks5://, http://,
// https://, ssh://, snell://, wireguard://, wg://) into a ClientNode.
func ParseShareLink(uri string) (ClientNode, error) {
	uri = strings.TrimSpace(uri)
	lower := strings.ToLower(uri)
	switch {
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(uri)
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(uri)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(uri)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(uri)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2(uri)
	case strings.HasPrefix(lower, "hysteria://"), strings.HasPrefix(lower, "hy1://"):
		return parseHysteria(uri)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUIC(uri)
	case strings.HasPrefix(lower, "anytls://"):
		return parseAnyTLS(uri)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseHTTP(uri)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"):
		return parseSocks(uri)
	case strings.HasPrefix(lower, "ssh://"):
		return parseSSH(uri)
	case strings.HasPrefix(lower, "snell://"):
		return parseSnell(uri)
	case strings.HasPrefix(lower, "wireguard://"), strings.HasPrefix(lower, "wg://"):
		return parseWireGuard(uri)
	default:
		return ClientNode{}, fmt.Errorf("unsupported link scheme")
	}
}

// shareHostPort returns the hostname and port (defaulting to 443) from a
// parsed URL.
func shareHostPort(u *url.URL) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	port := 443
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", p)
		}
		port = n
	}
	return host, port, nil
}

// shareName extracts the URL fragment as the node display name.
func shareName(u *url.URL) string {
	return strings.TrimSpace(u.Fragment)
}

func shareRequiredHostPort(u *url.URL) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	p := u.Port()
	if p == "" {
		return "", 0, fmt.Errorf("missing port")
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", p)
	}
	return host, n, nil
}

func shareNameOrHostPort(u *url.URL, host string, port int) string {
	if name := shareName(u); name != "" {
		return name
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}

func splitOrNil(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}

// parseWSQuery fills TransportSettings from the shared type/path/host query
// params (used by vless / trojan links).
func parseWSQuery(q url.Values, t *TransportSettings) error {
	transportType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	switch transportType {
	case "", "tcp", "none":
		return nil
	case "ws":
		*t = TransportSettings{Type: "ws", Path: q.Get("path"), Headers: map[string]string{}}
	case "httpupgrade":
		*t = TransportSettings{Type: "httpupgrade", Path: q.Get("path"), Headers: map[string]string{}}
	default:
		return fmt.Errorf("unsupported transport %q", transportType)
	}
	if h := q.Get("host"); h != "" {
		t.Headers["Host"] = h
	}
	if v := q.Get("maxEarlyData"); v != "" {
		t.MaxEarlyData = atoiSafe(v)
	}
	if h := q.Get("earlyDataHeaderName"); h != "" {
		t.EarlyDataHeader = h
	}
	return nil
}

// parseTLSSecurity maps the security/sni/pbk/sid/fp query params of a share
// link onto TLSSettings. insecure is the already-resolved skip-verify flag
// (see insecureFromQuery), so every spelling is honored by the caller.
func parseTLSSecurity(security, sni, pbk, sid string, insecure bool, fingerprint string, t *TLSSettings) error {
	t.Fingerprint = fingerprint
	switch security {
	case "reality":
		if pbk == "" {
			return fmt.Errorf("reality link missing public key")
		}
		t.Enabled = true
		t.ServerName = sni
		t.Reality = RealitySettings{Enabled: true, PublicKey: pbk, ShortID: splitOrNil(sid)}
	case "tls", "xtls":
		t.Enabled = true
		t.ServerName = sni
		if insecure {
			t.Insecure = true
		}
	case "none", "":
		// plaintext
	default:
		return fmt.Errorf("unsupported security %q", security)
	}
	return nil
}

func parseVLESS(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid vless link: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return ClientNode{}, fmt.Errorf("vless link missing uuid")
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "vless"}
	cn.User.UUID = u.User.Username()
	cn.Settings.Flow = q.Get("flow")
	cn.Settings.PacketEncoding = q.Get("packetEncoding")
	if err := parseWSQuery(q, &cn.Settings.Transport); err != nil {
		return ClientNode{}, err
	}
	if err := parseTLSSecurity(q.Get("security"), q.Get("sni"), q.Get("pbk"), q.Get("sid"), insecureFromQuery(q), q.Get("fp"), &cn.Settings.TLS); err != nil {
		return ClientNode{}, err
	}
	if a := q.Get("alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	return cn, nil
}

func parseVMessPayload(uri string) (map[string]any, error) {
	raw := uri[len("vmess://"):]
	var data []byte
	var err error
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		data, err = encoding.DecodeString(raw)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vmess link is not valid base64")
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("vmess link payload is not valid JSON: %w", err)
	}
	return obj, nil
}

// shareLinkSourceName recovers naming metadata without accepting connection
// settings that failed parsing. It lets subscription sync retain only the
// corresponding old node when a URI uses an unsupported transport.
func shareLinkSourceName(uri string) string {
	if strings.HasPrefix(strings.ToLower(uri), "vmess://") {
		obj, err := parseVMessPayload(uri)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(strOf(obj, "ps"))
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme == "" {
		return ""
	}
	return shareName(u)
}

func parseVMess(uri string) (ClientNode, error) {
	obj, err := parseVMessPayload(uri)
	if err != nil {
		return ClientNode{}, err
	}
	host := strOf(obj, "add")
	port := intOf(obj, "port")
	if host == "" || port <= 0 || port > 65535 {
		return ClientNode{}, fmt.Errorf("vmess link missing server/port")
	}
	cn := ClientNode{Name: strOf(obj, "ps"), Server: host, ServerPort: port, Type: "vmess"}
	cn.User.UUID = strOf(obj, "id")
	if cn.User.UUID == "" {
		return ClientNode{}, fmt.Errorf("vmess link missing uuid")
	}
	cn.Settings.VMessAlterID = intOf(obj, "aid")
	cn.Settings.VMessSecurity = strOf(obj, "scy")
	if cn.Settings.VMessSecurity == "" {
		cn.Settings.VMessSecurity = "auto"
	}
	network := strings.ToLower(strings.TrimSpace(strOf(obj, "net")))
	switch network {
	case "", "tcp", "none":
	case "ws", "httpupgrade":
		cn.Settings.Transport = TransportSettings{Type: network, Path: strOf(obj, "path"), Headers: map[string]string{}}
		if h := strOf(obj, "host"); h != "" {
			cn.Settings.Transport.Headers["Host"] = h
		}
	default:
		return ClientNode{}, fmt.Errorf("unsupported transport %q", network)
	}
	switch strOf(obj, "tls") {
	case "reality":
		cn.Settings.TLS.Enabled = true
		cn.Settings.TLS.ServerName = strOf(obj, "sni")
		cn.Settings.TLS.Fingerprint = strOf(obj, "fp")
		cn.Settings.TLS.Reality = RealitySettings{Enabled: true, PublicKey: strOf(obj, "pbk"), ShortID: splitOrNil(strOf(obj, "sid"))}
	case "tls":
		cn.Settings.TLS.Enabled = true
		cn.Settings.TLS.ServerName = strOf(obj, "sni")
		cn.Settings.TLS.Fingerprint = strOf(obj, "fp")
		if insecureFromMap(obj) {
			cn.Settings.TLS.Insecure = true
		}
	}
	if a := strOf(obj, "alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	return cn, nil
}

func parseShadowsocks(uri string) (ClientNode, error) {
	rest := uri[len("ss://"):]
	name := ""
	// The fragment starts at the first '#': base64, host and port never contain
	// one, while a sloppy unescaped display name might ("#香港#01").
	if i := strings.Index(rest, "#"); i >= 0 {
		name = strings.TrimSpace(unescapeSharePart(rest[i+1:]))
		rest = rest[:i]
	}
	// SIP002 plugin parameter: ss://base64(method:pass)@host:port/?plugin=…
	plugin := ""
	if i := strings.Index(rest, "?"); i >= 0 {
		if q, err := url.ParseQuery(rest[i+1:]); err == nil {
			plugin = q.Get("plugin")
		}
		rest = rest[:i]
	}
	// SIP002 allows (and this panel's own BuildShareLink emits) an empty path
	// before the query: host:port/?plugin=…
	rest = strings.TrimSuffix(rest, "/")
	if !strings.Contains(rest, "@") {
		// Legacy form: ss://base64(method:password@host:port)
		if d, ok := decodeSSBase64(unescapeSharePart(rest)); ok && strings.Contains(d, "@") {
			rest = d
		}
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return ClientNode{}, fmt.Errorf("ss link missing @")
	}
	userinfo, hostport := rest[:at], rest[at+1:]
	host, port, err := splitHostPort(hostport)
	if err != nil {
		return ClientNode{}, err
	}
	// userinfo is base64(method:password) (possibly percent-encoded padding) or
	// the SIP002 plain form, where method and password are percent-encoded.
	decoded := unescapeSharePart(userinfo)
	if d, ok := decodeSSBase64(decoded); ok {
		decoded = d
	}
	method, password, ok := strings.Cut(decoded, ":")
	if !ok || method == "" || password == "" {
		return ClientNode{}, fmt.Errorf("ss link missing method/password")
	}
	cn := ClientNode{Name: name, Server: host, ServerPort: port, Type: "shadowsocks"}
	cn.Settings.Method = method
	cn.Settings.SSPlugin = plugin
	// Present the credential as a fixed single-user PSK so every writer
	// (links/clash/sing-box/surge) emits it verbatim via SSClientPassword.
	cn.Settings.SingleUser = true
	cn.Settings.SSServerPSK = password
	return cn, nil
}

// unescapeSharePart percent-decodes one share-link component. PathUnescape is
// used rather than QueryUnescape so a literal '+' (common in base64 keys) is
// preserved. A malformed escape keeps the original text instead of failing the
// whole link.
func unescapeSharePart(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// decodeSSBase64 accepts every base64 alphabet/padding combination seen in
// ss:// links, but only when the result looks like method:password text, so a
// plain SIP002 userinfo that happens to be valid base64 is not mangled.
func decodeSSBase64(s string) (string, bool) {
	for _, encoding := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding,
	} {
		d, err := encoding.DecodeString(s)
		if err != nil {
			continue
		}
		text := string(d)
		if utf8.ValidString(text) && strings.Contains(text, ":") {
			return text, true
		}
	}
	return "", false
}

func splitHostPort(s string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid host:port %q", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

func parseTrojan(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid trojan link: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return ClientNode{}, fmt.Errorf("trojan link missing password")
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "trojan"}
	cn.User.Password = u.User.Username()
	if err := parseWSQuery(q, &cn.Settings.Transport); err != nil {
		return ClientNode{}, err
	}
	if err := parseTLSSecurity(q.Get("security"), q.Get("sni"), q.Get("pbk"), q.Get("sid"), insecureFromQuery(q), q.Get("fp"), &cn.Settings.TLS); err != nil {
		return ClientNode{}, err
	}
	// trojan is TLS by nature; a link without a security param still means TLS.
	if !cn.Settings.TLS.Enabled && !cn.Settings.TLS.Reality.Enabled {
		cn.Settings.TLS.Enabled = true
		cn.Settings.TLS.ServerName = q.Get("sni")
		// insecure was already resolved by parseTLSSecurity above if security was set;
		// for a link with no security param at all, check again here.
		if insecureFromQuery(q) {
			cn.Settings.TLS.Insecure = true
		}
	}
	if a := q.Get("alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	return cn, nil
}

func parseHysteria2(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid hysteria2 link: %w", err)
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "hysteria2"}
	if u.User != nil {
		cn.User.Password = u.User.Username()
		// Hysteria2 supports both auth@host and username:password@host.
		// sing-box expects the complete auth string in its password field.
		if password, ok := u.User.Password(); ok {
			cn.User.Password += ":" + password
		}
	}
	cn.Settings.TLS.Enabled = true
	cn.Settings.TLS.ServerName = q.Get("sni")
	if insecureFromQuery(q) {
		cn.Settings.TLS.Insecure = true
	}
	if obfsType := strings.ToLower(strings.TrimSpace(q.Get("obfs"))); obfsType == "salamander" || obfsType == "gecko" {
		cn.Settings.ObfsType = obfsType
		cn.Settings.ObfsPassword = q.Get("obfs-password")
		if obfsType == "gecko" {
			cn.Settings.GeckoMinPacketSize = atoiSafe(firstQueryValue(q, "obfs-min-packet-size", "min_packet_size"))
			cn.Settings.GeckoMaxPacketSize = atoiSafe(firstQueryValue(q, "obfs-max-packet-size", "max_packet_size"))
		}
	}
	if v := q.Get("up"); v != "" {
		cn.Settings.UpMbps = atoiSafe(v)
	}
	if v := q.Get("down"); v != "" {
		cn.Settings.DownMbps = atoiSafe(v)
	}
	if a := q.Get("alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	return cn, nil
}

func firstQueryValue(q url.Values, keys ...string) string {
	for _, key := range keys {
		if value := q.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func parseHysteria(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid hysteria link: %w", err)
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "hysteria"}
	cn.User.Password = q.Get("auth")
	cn.Settings.TLS.Enabled = true
	cn.Settings.TLS.ServerName = q.Get("peer")
	if insecureFromQuery(q) {
		cn.Settings.TLS.Insecure = true
	}
	cn.Settings.UpMbps = atoiSafe(q.Get("upmbps"))
	cn.Settings.DownMbps = atoiSafe(q.Get("downmbps"))
	if v := q.Get("obfs"); v != "" {
		cn.Settings.ObfsPassword = v
	}
	return cn, nil
}

func parseTUIC(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid tuic link: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return ClientNode{}, fmt.Errorf("tuic link missing uuid")
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "tuic"}
	cn.User.UUID = u.User.Username()
	if pw, ok := u.User.Password(); ok {
		cn.User.Password = pw
	}
	cn.Settings.TLS.Enabled = true
	cn.Settings.TLS.ServerName = q.Get("sni")
	if insecureFromQuery(q) {
		cn.Settings.TLS.Insecure = true
	}
	if cc := q.Get("congestion_control"); cc != "" {
		cn.Settings.CongestionControl = cc
	}
	if v := q.Get("udp_relay_mode"); v != "" {
		cn.Settings.TUICUDPRelayMode = v
	}
	if a := q.Get("alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	return cn, nil
}

func parseAnyTLS(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid anytls link: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return ClientNode{}, fmt.Errorf("anytls link missing password")
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "anytls"}
	cn.User.Password = u.User.Username()
	cn.Settings.TLS.Enabled = true
	cn.Settings.TLS.ServerName = q.Get("sni")
	if insecureFromQuery(q) {
		cn.Settings.TLS.Insecure = true
	}
	if a := q.Get("alpn"); a != "" {
		cn.Settings.TLS.ALPN = splitList(a)
	}
	if fp := q.Get("fp"); fp != "" {
		cn.Settings.TLS.Fingerprint = fp
	}
	if v := q.Get("udp_over_stream"); v == "1" || strings.EqualFold(v, "true") {
		cn.Settings.AnyTLSUDPOverStream = true
	}
	return cn, nil
}

// parseHTTP consumes an explicitly supplied proxy URI. A resource URL is not a
// proxy endpoint: fetching subscriptions remains the caller's responsibility.
func parseHTTP(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid HTTP proxy link: %w", err)
	}
	if u.Path != "" && u.Path != "/" {
		return ClientNode{}, fmt.Errorf("HTTP proxy link must not contain a resource path")
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	secure := strings.EqualFold(u.Scheme, "https")
	if u.Port() == "" && !secure {
		port = 80
	}
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "http"}
	if u.User != nil {
		cn.Settings.Username = u.User.Username()
		cn.Settings.Password, _ = u.User.Password()
	}
	q := u.Query()
	cn.Settings.TLS = TLSSettings{
		Enabled: secure, ServerName: firstQueryValue(q, "sni", "peer"),
		Insecure: insecureFromQuery(q), Fingerprint: q.Get("fp"),
	}
	if alpn := q.Get("alpn"); alpn != "" {
		cn.Settings.TLS.ALPN = splitList(alpn)
	}
	return cn, nil
}

func parseSocks(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid socks link: %w", err)
	}
	host, port, err := shareHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	cn := ClientNode{Name: shareName(u), Server: host, ServerPort: port, Type: "socks"}
	if u.User != nil {
		cn.Settings.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			cn.Settings.Password = pw
		}
	}
	return cn, nil
}

func parseSSH(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid ssh link: %w", err)
	}
	host, port, err := shareRequiredHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	var username, password string
	var hasPassword bool
	if u.User != nil {
		username = u.User.Username()
		password, hasPassword = u.User.Password()
	}
	if username == "" || !hasPassword || password == "" {
		return ClientNode{}, fmt.Errorf("SSH 节点暂只支持密码认证")
	}
	cn := ClientNode{
		Name:       shareNameOrHostPort(u, host, port),
		Server:     host,
		ServerPort: port,
		Type:       "ssh",
	}
	cn.Settings.Username = username
	cn.Settings.Password = password
	return cn, nil
}

func parseSnell(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid snell link: %w", err)
	}
	host, port, err := shareRequiredHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
	}
	if psk == "" {
		return ClientNode{}, fmt.Errorf("Snell psk 缺失")
	}
	q := u.Query()
	version := 1
	if q.Has("version") {
		n, err := strconv.Atoi(strings.TrimSpace(q.Get("version")))
		if err != nil || n < 1 || n > 5 {
			return ClientNode{}, fmt.Errorf("Snell version 无效")
		}
		version = n
	}
	obfsMode := strings.TrimSpace(q.Get("obfs"))
	if obfsMode != "" && obfsMode != "http" && obfsMode != "tls" && obfsMode != "shadow-tls" {
		return ClientNode{}, fmt.Errorf("Snell obfs 无效")
	}
	obfsHost := strings.TrimSpace(q.Get("obfs-host"))
	if obfsHost != "" && obfsMode == "" {
		return ClientNode{}, fmt.Errorf("Snell obfs-host 需要 obfs")
	}
	cn := ClientNode{
		Name:       shareNameOrHostPort(u, host, port),
		Server:     host,
		ServerPort: port,
		Type:       "snell",
	}
	cn.Settings.SnellPSK = psk
	cn.Settings.SnellVersion = version
	cn.Settings.SnellObfsMode = obfsMode
	cn.Settings.SnellObfsHost = obfsHost
	return cn, nil
}

func normalizeBase64QueryValue(value string) string {
	if value == "" {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSpace(value), " ", "+")
}

func resolveWireGuardLocalAddress(q url.Values) (ip, ipv6 string) {
	ip = strings.TrimSpace(firstQueryValue(q, "ip", "ipv4"))
	ipv6 = strings.TrimSpace(firstQueryValue(q, "ipv6"))
	combined := splitList(firstQueryValue(q, "address", "addresses", "local-address", "local_address"))
	if ip == "" {
		for _, item := range combined {
			if !strings.Contains(item, ":") {
				ip = item
				break
			}
		}
	}
	if ipv6 == "" {
		for _, item := range combined {
			if strings.Contains(item, ":") {
				ipv6 = item
				break
			}
		}
	}
	return ip, ipv6
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseWireGuardReservedString(value string) ([]int, string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, "", nil
	}
	items := splitList(value)
	if len(items) > 0 {
		allDigits := true
		for _, item := range items {
			if !isASCIIDigits(item) {
				allDigits = false
				break
			}
		}
		if allDigits {
			out := make([]int, len(items))
			for i, item := range items {
				n, err := strconv.Atoi(item)
				if err != nil || n < 0 || n > 255 {
					return nil, "", fmt.Errorf("WireGuard reserved 无效")
				}
				out[i] = n
			}
			return out, "", nil
		}
	}
	return nil, value, nil
}

func parseWireGuard(uri string) (ClientNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return ClientNode{}, fmt.Errorf("invalid wireguard link: %w", err)
	}
	host, port, err := shareRequiredHostPort(u)
	if err != nil {
		return ClientNode{}, err
	}
	q := u.Query()
	privateKey := ""
	if u.User != nil {
		privateKey = strings.TrimSpace(u.User.Username())
	}
	if privateKey == "" {
		privateKey = normalizeBase64QueryValue(firstQueryValue(q, "private-key", "private_key", "privatekey", "secret-key", "secretkey"))
	}
	if privateKey == "" {
		return ClientNode{}, fmt.Errorf("WireGuard private-key 缺失")
	}
	publicKey := normalizeBase64QueryValue(firstQueryValue(q, "public-key", "public_key", "publickey", "peer-public-key", "peer_public_key"))
	if publicKey == "" {
		return ClientNode{}, fmt.Errorf("WireGuard public-key 缺失")
	}
	ip, ipv6 := resolveWireGuardLocalAddress(q)
	if ip == "" {
		return ClientNode{}, fmt.Errorf("WireGuard ip 缺失")
	}
	allowedIPs := splitList(firstQueryValue(q, "allowed-ips", "allowed_ips", "allowedips"))
	if len(allowedIPs) == 0 {
		allowedIPs = []string{"0.0.0.0/0"}
	}
	dns := splitList(firstQueryValue(q, "dns"))
	preSharedKey := normalizeBase64QueryValue(firstQueryValue(q, "pre-shared-key", "pre_shared_key", "presharedkey"))
	reservedBytes, reservedRaw, err := parseWireGuardReservedString(firstQueryValue(q, "reserved", "reserve"))
	if err != nil {
		return ClientNode{}, err
	}
	var persistentKeepalive *int
	if v := strings.TrimSpace(firstQueryValue(q, "persistent-keepalive", "persistent_keepalive", "persistentKeepalive")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return ClientNode{}, fmt.Errorf("WireGuard persistent-keepalive 无效")
		}
		persistentKeepalive = &n
	}
	mtu := 0
	if v := strings.TrimSpace(q.Get("mtu")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return ClientNode{}, fmt.Errorf("WireGuard mtu 无效")
		}
		mtu = n
	}
	var remoteDNSResolve *bool
	if v := strings.TrimSpace(firstQueryValue(q, "remote-dns-resolve", "remote_dns_resolve", "remoteDnsResolve")); v != "" {
		b := isTruthy(v)
		remoteDNSResolve = &b
	}
	var udp *bool
	if q.Has("udp") && strings.TrimSpace(q.Get("udp")) != "" {
		b := isTruthy(q.Get("udp"))
		udp = &b
	}
	cn := ClientNode{
		Name:       shareNameOrHostPort(u, host, port),
		Server:     host,
		ServerPort: port,
		Type:       "wireguard",
		UDP:        udp,
	}
	cn.Settings.WGPrivateKey = privateKey
	cn.Settings.WGPublicKey = publicKey
	cn.Settings.WGPreSharedKey = preSharedKey
	cn.Settings.WGIP = ip
	cn.Settings.WGIPv6 = ipv6
	cn.Settings.WGAllowedIPs = allowedIPs
	cn.Settings.WGDNS = dns
	cn.Settings.WGReservedBytes = reservedBytes
	cn.Settings.WGReservedRaw = reservedRaw
	cn.Settings.WGMTU = mtu
	cn.Settings.WGPersistentKeepalive = persistentKeepalive
	cn.Settings.WGDialerProxy = strings.TrimSpace(firstQueryValue(q, "dialer-proxy", "dialer_proxy", "dialerProxy"))
	cn.Settings.WGRemoteDNSResolve = remoteDNSResolve
	return cn, nil
}

func strOf(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func intOf(m map[string]any, k string) int {
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case string:
		return atoiSafe(v)
	}
	return 0
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// isTruthy reports whether a share-link value means "on". Clients disagree on
// spelling (1 / true / yes / on), so treat any of them — case-insensitively —
// as true, and everything else (including "0" and "false") as false.
func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// normalizeKey lowercases a query/JSON key and drops '-'/'_' so that
// allowInsecure, allow_insecure and skip-cert-verify all collapse onto a
// single canonical form for matching.
func normalizeKey(k string) string {
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "-", "")
	k = strings.ReplaceAll(k, "_", "")
	return k
}

// insecureKeys is the set of normalized keys under which the various clients
// export a "skip TLS certificate verification" flag.
var insecureKeys = map[string]bool{
	"allowinsecure":    true,
	"insecure":         true,
	"allowinsecuretls": true,
	"skipcertverify":   true,
	"tlsinsecure":      true,
}

// insecureFromQuery reports whether a share-link query carries a truthy
// "skip TLS verification" flag under ANY of its common spellings, matched
// case-insensitively and ignoring '-'/'_' separators. Different clients emit
// allowInsecure / allowinsecure / insecure / allow_insecure / skip-cert-verify,
// so a single fixed key (as before) silently dropped most of them.
func insecureFromQuery(q url.Values) bool {
	for k, vs := range q {
		if !insecureKeys[normalizeKey(k)] {
			continue
		}
		for _, v := range vs {
			if isTruthy(v) {
				return true
			}
		}
	}
	return false
}

// insecureFromMap is the same check for the vmess JSON payload map, whose values
// may be strings or numbers depending on the exporter.
func insecureFromMap(m map[string]any) bool {
	for k, v := range m {
		if !insecureKeys[normalizeKey(k)] {
			continue
		}
		switch val := v.(type) {
		case string:
			if isTruthy(val) {
				return true
			}
		case bool:
			if val {
				return true
			}
		case float64:
			if val != 0 {
				return true
			}
		}
	}
	return false
}
