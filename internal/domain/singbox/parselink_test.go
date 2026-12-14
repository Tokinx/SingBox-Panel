package singbox

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// TestParseShareLinkRoundTrip builds a node, serializes it to a share link,
// parses it back, and verifies the identity/address survive.
func TestParseShareLinkRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		node ClientNode
	}{
		{
			name: "vless reality ws",
			node: ClientNode{
				Name: "HK 节点", Server: "1.2.3.4", ServerPort: 443, Type: "vless",
				Settings: InboundSettings{
					Flow:           "xtls-rprx-vision",
					PacketEncoding: "xudp",
					Transport:      TransportSettings{Type: "ws", Path: "/path", Headers: map[string]string{"Host": "example.com"}, MaxEarlyData: 2048, EarlyDataHeader: "Sec-WebSocket-Protocol"},
					TLS:            TLSSettings{Enabled: true, ServerName: "example.com", Fingerprint: "firefox", Reality: RealitySettings{Enabled: true, PublicKey: "abc123", ShortID: []string{"abcd"}}},
				},
				User: ProxyUser{UUID: "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
			},
		},
		{
			name: "vless tcp none",
			node: ClientNode{
				Name: "US", Server: "8.8.8.8", ServerPort: 8443, Type: "vless",
				User: ProxyUser{UUID: "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
			},
		},
		{
			name: "shadowsocks",
			node: ClientNode{
				Name: "SS", Server: "1.1.1.1", ServerPort: 10009, Type: "shadowsocks",
				Settings: InboundSettings{Method: "aes-256-gcm", SingleUser: true, SSServerPSK: "secret"},
			},
		},
		{
			name: "trojan",
			node: ClientNode{
				Name: "Trojan", Server: "tro.example.com", ServerPort: 443, Type: "trojan",
				Settings: InboundSettings{TLS: TLSSettings{Enabled: true, ServerName: "tro.example.com", Fingerprint: "safari"}},
				User:     ProxyUser{Password: "mypass"},
			},
		},
		{
			name: "trojan httpupgrade",
			node: ClientNode{
				Name: "TrojanUp", Server: "tro2.example.com", ServerPort: 443, Type: "trojan",
				Settings: InboundSettings{
					Transport: TransportSettings{Type: "httpupgrade", Path: "/up", Headers: map[string]string{"Host": "cdn.example.com"}},
					TLS:       TLSSettings{Enabled: true, ServerName: "cdn.example.com", Fingerprint: "random", Insecure: true},
				},
				User: ProxyUser{Password: "pass2"},
			},
		},
		{
			name: "hysteria2",
			node: ClientNode{
				Name: "Hy2", Server: "hy.example.com", ServerPort: 443, Type: "hysteria2",
				Settings: InboundSettings{TLS: TLSSettings{Enabled: true, ServerName: "hy.example.com", ALPN: []string{"h3"}}, ObfsType: "gecko", ObfsPassword: "obfspw", GeckoMinPacketSize: 512, GeckoMaxPacketSize: 1200, UpMbps: 50, DownMbps: 100},
				User:     ProxyUser{Password: "hypw"},
			},
		},
		{
			name: "tuic",
			node: ClientNode{
				Name: "TUIC", Server: "tuic.example.com", ServerPort: 443, Type: "tuic",
				Settings: InboundSettings{TLS: TLSSettings{Enabled: true, ServerName: "tuic.example.com", ALPN: []string{"h3"}}, CongestionControl: "bbr", TUICUDPRelayMode: "stable"},
				User:     ProxyUser{UUID: "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", Password: "tuicpw"},
			},
		},
		{
			name: "anytls",
			node: ClientNode{
				Name: "AnyTLS", Server: "any.example.com", ServerPort: 8443, Type: "anytls",
				Settings: InboundSettings{TLS: TLSSettings{Enabled: true, ServerName: "any.example.com", Insecure: true, ALPN: []string{"h2"}, Fingerprint: "firefox"}, AnyTLSUDPOverStream: true},
				User:     ProxyUser{Password: "anypw"},
			},
		},
		{
			name: "vmess ws tls",
			node: ClientNode{
				Name: "Vmess", Server: "vm.example.com", ServerPort: 443, Type: "vmess",
				Settings: InboundSettings{
					VMessSecurity: "auto",
					Transport:     TransportSettings{Type: "ws", Path: "/v2", Headers: map[string]string{"Host": "vm.example.com"}},
					TLS:           TLSSettings{Enabled: true, ServerName: "vm.example.com", Fingerprint: "chrome"},
				},
				User: ProxyUser{UUID: "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link, err := BuildShareLink(tc.node)
			if err != nil {
				t.Fatalf("BuildShareLink: %v", err)
			}
			got, err := ParseShareLink(link)
			if err != nil {
				t.Fatalf("ParseShareLink(%q): %v", link, err)
			}
			if got.Type != tc.node.Type {
				t.Errorf("type = %q, want %q", got.Type, tc.node.Type)
			}
			if got.Server != tc.node.Server {
				t.Errorf("server = %q, want %q", got.Server, tc.node.Server)
			}
			if got.ServerPort != tc.node.ServerPort {
				t.Errorf("port = %d, want %d", got.ServerPort, tc.node.ServerPort)
			}
			if got.Name != tc.node.Name {
				t.Errorf("name = %q, want %q", got.Name, tc.node.Name)
			}
			if got.User.UUID != tc.node.User.UUID {
				t.Errorf("uuid = %q, want %q", got.User.UUID, tc.node.User.UUID)
			}
			if got.User.Password != tc.node.User.Password {
				t.Errorf("password mismatch: got %q want %q", got.User.Password, tc.node.User.Password)
			}
			// shadowsocks: the credential round-trips through SSServerPSK.
			if tc.node.Type == "shadowsocks" && got.Settings.SSServerPSK != tc.node.Settings.SSServerPSK {
				t.Errorf("ss psk = %q, want %q", got.Settings.SSServerPSK, tc.node.Settings.SSServerPSK)
			}
			if tc.node.Type == "hysteria2" {
				if got.Settings.ObfsType != tc.node.Settings.ObfsType || got.Settings.ObfsPassword != tc.node.Settings.ObfsPassword ||
					got.Settings.GeckoMinPacketSize != tc.node.Settings.GeckoMinPacketSize || got.Settings.GeckoMaxPacketSize != tc.node.Settings.GeckoMaxPacketSize {
					t.Errorf("hysteria2 obfs = %#v, want %#v", got.Settings, tc.node.Settings)
				}
			}
			if tc.node.Settings.TLS.Reality.Enabled && got.Settings.TLS.Reality.PublicKey != tc.node.Settings.TLS.Reality.PublicKey {
				t.Errorf("reality pbk = %q, want %q", got.Settings.TLS.Reality.PublicKey, tc.node.Settings.TLS.Reality.PublicKey)
			}
			if tc.node.Settings.Transport.Type == "ws" && got.Settings.Transport.Path != tc.node.Settings.Transport.Path {
				t.Errorf("ws path = %q, want %q", got.Settings.Transport.Path, tc.node.Settings.Transport.Path)
			}
			if got.Settings.Transport.Type != tc.node.Settings.Transport.Type {
				t.Errorf("transport = %q, want %q", got.Settings.Transport.Type, tc.node.Settings.Transport.Type)
			}
			if got.Settings.Transport.MaxEarlyData != tc.node.Settings.Transport.MaxEarlyData {
				t.Errorf("max early data = %d, want %d", got.Settings.Transport.MaxEarlyData, tc.node.Settings.Transport.MaxEarlyData)
			}
			if got.Settings.Transport.EarlyDataHeader != tc.node.Settings.Transport.EarlyDataHeader {
				t.Errorf("early data header = %q, want %q", got.Settings.Transport.EarlyDataHeader, tc.node.Settings.Transport.EarlyDataHeader)
			}
			if got.Settings.TLS.Fingerprint != tc.node.Settings.TLS.Fingerprint {
				t.Errorf("fingerprint = %q, want %q", got.Settings.TLS.Fingerprint, tc.node.Settings.TLS.Fingerprint)
			}
			if got.Settings.PacketEncoding != tc.node.Settings.PacketEncoding {
				// BuildShareLink defaults vless to xudp; an empty original means
				// "use the default", so the round trip legitimately yields xudp.
				if !(tc.node.Type == "vless" && tc.node.Settings.PacketEncoding == "" && got.Settings.PacketEncoding == "xudp") {
					t.Errorf("packet encoding = %q, want %q", got.Settings.PacketEncoding, tc.node.Settings.PacketEncoding)
				}
			}
			if tc.node.Settings.TLS.Insecure && !got.Settings.TLS.Insecure {
				t.Errorf("insecure should survive round trip")
			}
		})
	}
}

func TestParseShareLinkErrors(t *testing.T) {
	for _, uri := range []string{"", "http://example.com/subscription", "vless://", "vmess://not-base64", "ss://bad"} {
		if _, err := ParseShareLink(uri); err == nil {
			t.Errorf("ParseShareLink(%q) should fail", uri)
		}
	}
}

// TestParseShareLinkInsecure verifies the skip-cert-verify flag is recognized
// regardless of the spelling or letter case different clients export, and that
// an explicit "off" value is not misread as on.
func TestParseShareLinkInsecure(t *testing.T) {
	uuid := "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	cases := []struct {
		name string
		uri  string
		want bool
	}{
		{"vless allowInsecure=1", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&allowInsecure=1#n", true},
		{"vless lowercase allowinsecure", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&allowinsecure=1#n", true},
		{"vless insecure=true", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&insecure=true#n", true},
		{"vless skip-cert-verify", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&skip-cert-verify=1#n", true},
		{"vless Insecure mixed case", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&Insecure=true#n", true},
		{"vless insecure=0 stays off", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com&insecure=0#n", false},
		{"vless no flag stays off", "vless://" + uuid + "@1.2.3.4:443?security=tls&sni=a.com#n", false},
		{"trojan allowInsecure=true", "trojan://pw@t.com:443?security=tls&sni=t.com&allowInsecure=true#n", true},
		{"trojan allow_insecure", "trojan://pw@t.com:443?allow_insecure=1&sni=t.com#n", true},
		{"hysteria2 insecure=1", "hysteria2://pw@hy.com:443?sni=hy.com&insecure=1#n", true},
		{"hysteria2 skipcertverify", "hysteria2://pw@hy.com:443?sni=hy.com&skip-cert-verify=yes#n", true},
		{"tuic allow_insecure=1", "tuic://" + uuid + ":pw@tu.com:443?sni=tu.com&allow_insecure=1#n", true},
		{"tuic insecure alias", "tuic://" + uuid + ":pw@tu.com:443?sni=tu.com&insecure=on#n", true},
		{"anytls insecure=1", "anytls://pw@a.com:8443?sni=a.com&insecure=1#n", true},
		{"hysteria v1 insecure=1", "hysteria://h.com:443?auth=pw&peer=h.com&insecure=1#n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseShareLink(tc.uri)
			if err != nil {
				t.Fatalf("ParseShareLink(%q): %v", tc.uri, err)
			}
			if got.Settings.TLS.Insecure != tc.want {
				t.Errorf("insecure = %v, want %v", got.Settings.TLS.Insecure, tc.want)
			}
		})
	}
}

// TestParseVMessInsecure covers the base64-JSON vmess payload separately since
// its flag lives in a JSON object rather than the URL query.
func TestParseVMessInsecure(t *testing.T) {
	uuid := "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	cases := []struct {
		name string
		obj  map[string]any
		want bool
	}{
		{"allowInsecure string 1", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls", "allowInsecure": "1"}, true},
		{"skip-cert-verify string", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls", "skip-cert-verify": "1"}, true},
		{"insecure number 1", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls", "insecure": float64(1)}, true},
		{"insecure bool true", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls", "insecure": true}, true},
		{"insecure 0 stays off", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls", "insecure": "0"}, false},
		{"no flag stays off", map[string]any{"add": "v.com", "port": "443", "id": uuid, "tls": "tls"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.obj)
			uri := "vmess://" + base64.StdEncoding.EncodeToString(raw)
			got, err := ParseShareLink(uri)
			if err != nil {
				t.Fatalf("ParseShareLink: %v", err)
			}
			if got.Settings.TLS.Insecure != tc.want {
				t.Errorf("insecure = %v, want %v", got.Settings.TLS.Insecure, tc.want)
			}
		})
	}
}

func TestParseShareLinkRejectsUnsupportedTransport(t *testing.T) {
	uuid := "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	for _, uri := range []string{
		"vless://" + uuid + "@example.com:443?type=grpc",
		"trojan://secret@example.com:443?type=h2",
	} {
		if _, err := ParseShareLink(uri); err == nil {
			t.Fatalf("unsupported transport accepted: %s", uri)
		}
	}
	payload, _ := json.Marshal(map[string]any{"add": "example.com", "port": 443, "id": uuid, "net": "quic"})
	if _, err := ParseShareLink("vmess://" + base64.StdEncoding.EncodeToString(payload)); err == nil {
		t.Fatal("unsupported VMess transport accepted")
	}
}

func TestParseShadowsocksAcceptsUppercaseSchemeAndURLPadding(t *testing.T) {
	userinfo := base64.URLEncoding.EncodeToString([]byte("aes-256-gcm:secret"))
	node, err := ParseShareLink("SS://" + userinfo + "@example.com:8388#node")
	if err != nil {
		t.Fatal(err)
	}
	if node.Settings.Method != "aes-256-gcm" || node.Settings.SSServerPSK != "secret" {
		t.Fatalf("parsed node = %+v", node)
	}
}

func TestParseShareLinkTrimsALPNItems(t *testing.T) {
	uuid := "a2b0c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	node, err := ParseShareLink("vless://" + uuid + "@example.com:443?security=tls&alpn=h2,%20http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(node.Settings.TLS.ALPN) != 2 || node.Settings.TLS.ALPN[1] != "http/1.1" {
		t.Fatalf("ALPN = %#v", node.Settings.TLS.ALPN)
	}
}

func TestParseShareLinkSupportsAllPortedSchemes(t *testing.T) {
	const (
		wgPrivateKey = "cHJpdmF0ZS1rZXktcGxhY2Vob2xkZXI="
		wgPublicKey  = "cHVibGljLWtleS1wbGFjZWhvbGRlcg=="
	)
	cases := []struct {
		name     string
		uri      string
		wantType string
	}{
		{"ss", "ss://YWVzLTI1Ni1nY206cGFzc0BleGFtcGxlLmNvbTo4NDQz#SS", "shadowsocks"},
		{"vmess", "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MiLCJhZGQiOiJleGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjEyMzQ1Njc4LTEyMzQtMTIzNC0xMjM0LTEyMzQ1Njc4OTBhYiIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoiIiwiaG9zdCI6ImV4YW1wbGUuY29tIiwicGF0aCI6Ii93cyIsInRscyI6InRscyJ9", "vmess"},
		{"vless", "vless://12345678-1234-1234-1234-1234567890ab@example.com:443?type=ws&security=tls&host=example.com&path=%2Fws#VLESS", "vless"},
		{"trojan", "trojan://secret@example.com:443?type=ws&host=example.com&path=%2Ftrojan#Trojan", "trojan"},
		{"hysteria", "hysteria://example.com:443?upmbps=20&downmbps=100&obfs=salamander#Hysteria", "hysteria"},
		{"hysteria2", "hysteria2://password@example.com:443?sni=example.com#Hysteria2", "hysteria2"},
		{"socks5", "socks5://user:pass@example.com:1080#Socks", "socks"},
		{"anytls", "anytls://password@example.com:443?sni=example.com#AnyTLS", "anytls"},
		{"ssh", "ssh://demo-user:demo-pass@example.com:22#SSH", "ssh"},
		{"snell", "snell://placeholder-psk@example.com:44046?version=3#Snell", "snell"},
		{"wireguard", "wireguard://" + wgPrivateKey + "@example.com:51820?public-key=" + url.QueryEscape(wgPublicKey) + "&ip=172.16.0.2%2F32#WireGuard", "wireguard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cn, err := ParseShareLink(tc.uri)
			if err != nil {
				t.Fatalf("ParseShareLink(%q): %v", tc.uri, err)
			}
			if cn.Type != tc.wantType || cn.Name == "" {
				t.Fatalf("parsed = %+v, want type %q", cn, tc.wantType)
			}
		})
	}
}

func TestParseSSHShareLink(t *testing.T) {
	cn, err := ParseShareLink("ssh://demo%2Buser:p%40ss%3Aword@example.com:22#SSH-Encoded")
	if err != nil {
		t.Fatalf("ParseShareLink(ssh): %v", err)
	}
	if cn.Type != "ssh" || cn.Name != "SSH-Encoded" || cn.Server != "example.com" || cn.ServerPort != 22 ||
		cn.Settings.Username != "demo+user" || cn.Settings.Password != "p@ss:word" {
		t.Fatalf("parsed ssh = %+v", cn)
	}

	fallback, err := ParseShareLink("ssh://demo-user:demo-pass@example.com:2222")
	if err != nil {
		t.Fatalf("ParseShareLink(ssh fallback): %v", err)
	}
	if fallback.Name != "example.com:2222" {
		t.Fatalf("fallback name = %q, want example.com:2222", fallback.Name)
	}

	for _, bad := range []string{
		"ssh://demo-user@example.com:22#SSH-KeyOnly",
		"ssh://:demo-pass@example.com:22#SSH-NoUser",
		"ssh://demo-user:demo-pass@example.com#SSH-NoPort",
	} {
		if _, err := ParseShareLink(bad); err == nil {
			t.Fatalf("ParseShareLink(%q) should fail", bad)
		}
	}

	link, err := BuildShareLink(cn)
	if err != nil {
		t.Fatalf("BuildShareLink(ssh): %v", err)
	}
	roundTrip, err := ParseShareLink(link)
	if err != nil {
		t.Fatalf("ParseShareLink(%q): %v", link, err)
	}
	if roundTrip.Settings.Username != "demo+user" || roundTrip.Settings.Password != "p@ss:word" || roundTrip.Name != "SSH-Encoded" {
		t.Fatalf("ssh round trip = %+v", roundTrip)
	}
}

func TestParseSnellShareLink(t *testing.T) {
	cn, err := ParseShareLink("snell://placeholder%2Bpsk%2Fvalue@example.com:44046?version=5&obfs=shadow-tls&obfs-host=cdn.example.com#Snell-Encoded")
	if err != nil {
		t.Fatalf("ParseShareLink(snell): %v", err)
	}
	if cn.Type != "snell" || cn.Name != "Snell-Encoded" || cn.Server != "example.com" || cn.ServerPort != 44046 ||
		cn.Settings.SnellPSK != "placeholder+psk/value" || cn.Settings.SnellVersion != 5 ||
		cn.Settings.SnellObfsMode != "shadow-tls" || cn.Settings.SnellObfsHost != "cdn.example.com" {
		t.Fatalf("parsed snell = %+v", cn)
	}

	def, err := ParseShareLink("snell://placeholder-psk@example.com:44046")
	if err != nil {
		t.Fatalf("ParseShareLink(snell default): %v", err)
	}
	if def.Settings.SnellVersion != 1 || def.Name != "example.com:44046" {
		t.Fatalf("snell default = %+v", def)
	}
	for _, v := range []int{1, 2, 3, 4, 5} {
		got, err := ParseShareLink("snell://placeholder-psk@example.com:44046?version=" + string(rune('0'+v)) + "#Snell")
		if err != nil || got.Settings.SnellVersion != v {
			t.Fatalf("version %d failed: %+v %v", v, got, err)
		}
	}

	for _, bad := range []string{
		"snell://@example.com:44046#Snell-NoPsk",
		"snell://placeholder-psk@example.com:44046?version=6#Snell-InvalidVersion",
		"snell://placeholder-psk@example.com:44046?version=0#Snell-ZeroVersion",
		"snell://placeholder-psk@example.com:44046?obfs=unknown#Snell-InvalidObfsMode",
		"snell://placeholder-psk@example.com:44046?obfs-host=cdn.example.com#Snell-InvalidObfs",
		"snell://placeholder-psk@example.com#Snell-NoPort",
	} {
		if _, err := ParseShareLink(bad); err == nil {
			t.Fatalf("ParseShareLink(%q) should fail", bad)
		}
	}

	link, err := BuildShareLink(cn)
	if err != nil {
		t.Fatalf("BuildShareLink(snell): %v", err)
	}
	roundTrip, err := ParseShareLink(link)
	if err != nil {
		t.Fatalf("ParseShareLink(%q): %v", link, err)
	}
	if roundTrip.Settings.SnellPSK != "placeholder+psk/value" || roundTrip.Settings.SnellVersion != 5 ||
		roundTrip.Settings.SnellObfsMode != "shadow-tls" || roundTrip.Settings.SnellObfsHost != "cdn.example.com" {
		t.Fatalf("snell round trip = %+v", roundTrip)
	}
	if _, err := BuildShareLink(ClientNode{
		Name: "Snell-v6", Server: "example.com", ServerPort: 44046, Type: "snell",
		Settings: InboundSettings{SnellVersion: 6, SnellPSK: "123456789012"},
	}); err == nil {
		t.Fatal("BuildShareLink should reject snell v6")
	}
}

func TestParseWireGuardShareLink(t *testing.T) {
	const (
		wgPrivateKey   = "cHJpdmF0ZS1rZXkrcGxhY2Vob2xkZXI="
		wgPublicKey    = "cHVibGljLWtleS1wbGFjZWhvbGRlcg=="
		wgPreSharedKey = "cHJlc2hhcmVkLWtleS1wbGFjZWhvbGRlcg=="
	)
	uri := "wg://" + url.QueryEscape(wgPrivateKey) + "@example.com:51820" +
		"?public-key=" + url.QueryEscape(wgPublicKey) +
		"&pre-shared-key=" + url.QueryEscape(wgPreSharedKey) +
		"&address=172.16.0.2%2F32,2606%3A4700%3A110%3A8765%3Aabcd%3Aef01%3A2345%3A6789%2F128" +
		"&dns=1.1.1.1,8.8.8.8&mtu=1280&reserved=1,2,3" +
		"&dialer-proxy=%E5%89%8D%E7%BD%AE%E8%8A%82%E7%82%B9&udp=false" +
		"&persistent-keepalive=25&remote-dns-resolve=true#WG-Alias"

	cn, err := ParseShareLink(uri)
	if err != nil {
		t.Fatalf("ParseShareLink(wg): %v", err)
	}
	if cn.Type != "wireguard" || cn.Name != "WG-Alias" || cn.Server != "example.com" || cn.ServerPort != 51820 {
		t.Fatalf("wg header = %+v", cn)
	}
	st := cn.Settings
	if st.WGPrivateKey != wgPrivateKey || st.WGPublicKey != wgPublicKey || st.WGPreSharedKey != wgPreSharedKey {
		t.Fatalf("wg keys = %+v", st)
	}
	if st.WGIP != "172.16.0.2/32" || st.WGIPv6 != "2606:4700:110:8765:abcd:ef01:2345:6789/128" {
		t.Fatalf("wg ips = %q / %q", st.WGIP, st.WGIPv6)
	}
	if !reflect.DeepEqual(st.WGAllowedIPs, []string{"0.0.0.0/0"}) {
		t.Fatalf("default allowed-ips = %#v", st.WGAllowedIPs)
	}
	if !reflect.DeepEqual(st.WGDNS, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatalf("dns = %#v", st.WGDNS)
	}
	if !reflect.DeepEqual(st.WGReservedBytes, []int{1, 2, 3}) || st.WGMTU != 1280 || st.WGDialerProxy != "前置节点" {
		t.Fatalf("wg options = %+v", st)
	}
	if st.WGPersistentKeepalive == nil || *st.WGPersistentKeepalive != 25 ||
		st.WGRemoteDNSResolve == nil || !*st.WGRemoteDNSResolve ||
		cn.UDP == nil || *cn.UDP {
		t.Fatalf("wg pointer options = keepalive:%v remoteDNS:%v udp:%v", st.WGPersistentKeepalive, st.WGRemoteDNSResolve, cn.UDP)
	}

	// Alias coverage + unencoded '+' restoration in query keys + string reserved + fallback name
	aliasURI := "wireguard://@wg.example.com:51820?secret-key=abc+def=&peer_public_key=xyz+123=&ipv4=10.0.0.2/32&allowed_ips=10.0.0.0/8,::/0&reserve=AAAA"
	alias, err := ParseShareLink(aliasURI)
	if err != nil {
		t.Fatalf("ParseShareLink(alias): %v", err)
	}
	if alias.Name != "wg.example.com:51820" || alias.Settings.WGPrivateKey != "abc+def=" ||
		alias.Settings.WGPublicKey != "xyz+123=" || alias.Settings.WGIP != "10.0.0.2/32" ||
		!reflect.DeepEqual(alias.Settings.WGAllowedIPs, []string{"10.0.0.0/8", "::/0"}) ||
		alias.Settings.WGReservedRaw != "AAAA" {
		t.Fatalf("alias parsed = %+v", alias)
	}

	for _, bad := range []string{
		"wireguard://@wg.example.com:51820?public-key=pub&ip=10.0.0.2/32",
		"wireguard://priv@wg.example.com:51820?ip=10.0.0.2/32",
		"wireguard://priv@wg.example.com:51820?public-key=pub",
		"wireguard://priv@wg.example.com:51820?public-key=pub&ip=10.0.0.2/32&reserved=256,0,0",
		"wireguard://priv@wg.example.com:51820?public-key=pub&ip=10.0.0.2/32&mtu=0",
		"wireguard://priv@wg.example.com:51820?public-key=pub&ip=10.0.0.2/32&persistent-keepalive=-1",
	} {
		if _, err := ParseShareLink(bad); err == nil {
			t.Fatalf("ParseShareLink(%q) should fail", bad)
		}
	}

	link, err := BuildShareLink(cn)
	if err != nil {
		t.Fatalf("BuildShareLink(wg): %v", err)
	}
	roundTrip, err := ParseShareLink(link)
	if err != nil {
		t.Fatalf("ParseShareLink(%q): %v", link, err)
	}
	if roundTrip.Settings.WGPrivateKey != wgPrivateKey || roundTrip.Settings.WGPublicKey != wgPublicKey ||
		!reflect.DeepEqual(roundTrip.Settings.WGReservedBytes, []int{1, 2, 3}) ||
		roundTrip.UDP == nil || *roundTrip.UDP {
		t.Fatalf("wg round trip = %+v", roundTrip)
	}
}

func TestBuildClientOutboundRejectsUnsupportedExternalProtocols(t *testing.T) {
	for _, node := range []ClientNode{
		{Name: "SSH", Server: "example.com", ServerPort: 22, Type: "ssh", Settings: InboundSettings{Username: "u", Password: "p"}},
		{Name: "WG", Server: "example.com", ServerPort: 51820, Type: "wireguard", Settings: InboundSettings{WGPrivateKey: "priv", WGPublicKey: "pub", WGIP: "10.0.0.2/32"}},
		{Name: "Snell-v3", Server: "example.com", ServerPort: 44046, Type: "snell", Settings: InboundSettings{SnellVersion: 3, SnellPSK: "psk"}},
		{Name: "Snell-shadowtls", Server: "example.com", ServerPort: 44046, Type: "snell", Settings: InboundSettings{SnellVersion: 5, SnellPSK: "psk", SnellObfsMode: "shadow-tls", SnellObfsHost: "cdn.example.com"}},
	} {
		if _, err := BuildClientOutbound(node); err == nil {
			t.Fatalf("BuildClientOutbound(%s) should fail", node.Type)
		}
	}
	if err := (InboundSettings{SnellVersion: 3, SnellPSK: "psk"}).ValidateExternalClient("snell"); err != nil {
		t.Fatalf("ValidateExternalClient should accept snell v3: %v", err)
	}
	if err := (InboundSettings{SnellVersion: 3, SnellPSK: "psk"}).ValidateClientOutbound("snell"); err == nil {
		t.Fatal("ValidateClientOutbound must still reject snell v3")
	}
	if err := (InboundSettings{SnellVersion: 3, SnellPSK: "psk"}).Validate("snell"); err == nil {
		t.Fatal("Validate must still reject snell v3")
	}
	if !strings.Contains("wireguard", "wire") {
		t.Fatal("unreachable")
	}
}
