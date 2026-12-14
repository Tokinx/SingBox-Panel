package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/singbox"
)

func TestCustomNodeValidationAndRenderingForWireGuardSSHSnell(t *testing.T) {
	linkCases := []struct {
		name     string
		link     string
		wantType string
	}{
		{
			name:     "wireguard link",
			link:     "wg://cHJpdmF0ZS1rZXk=@wg.example.com:51820?public-key=cHVibGljLWtleQ%3D%3D&pre-shared-key=cHNrLWtleQ%3D%3D&address=172.16.0.2%2F32,2606%3A4700%3A110%3A8765%3A%3A2%2F128&dns=1.1.1.1,8.8.8.8&mtu=1280&reserved=1,2,3&dialer-proxy=%E5%89%8D%E7%BD%AE%E8%8A%82%E7%82%B9&persistent-keepalive=25&remote-dns-resolve=true&udp=false#WG-Link",
			wantType: "wireguard",
		},
		{
			name:     "ssh link",
			link:     "ssh://demo%2Buser:p%40ss@ssh.example.com:22#SSH-Link",
			wantType: "ssh",
		},
		{
			name:     "snell v3 link",
			link:     "snell://secret-psk@snell.example.com:44046?version=3&obfs=shadow-tls&obfs-host=cdn.example.com#Snell-Link",
			wantType: "snell",
		},
	}

	for _, tc := range linkCases {
		t.Run(tc.name, func(t *testing.T) {
			req := customNodeReq{Link: tc.link}
			parsedName, err := validateCustomNode(&req)
			if err != nil {
				t.Fatalf("validateCustomNode(%s): %v", tc.link, err)
			}
			if parsedName == "" {
				t.Fatal("expected parsed name from link")
			}
			n, ok := (&App{}).customNodeToNode(&model.CustomNode{Name: parsedName, Link: tc.link})
			if !ok || n.typ != tc.wantType {
				t.Fatalf("customNodeToNode = %+v (ok=%v), want type %q", n, ok, tc.wantType)
			}
			params := nodeParams(n)
			if params["协议"] != tc.wantType {
				t.Fatalf("nodeParams protocol = %q, want %q", params["协议"], tc.wantType)
			}
		})
	}

	structuredCases := []struct {
		name     string
		protocol string
		address  string
		port     int
		params   string
	}{
		{
			name:     "structured wireguard",
			protocol: "wireguard",
			address:  "wg.example.com",
			port:     51820,
			params:   `{"private_key":"priv-key","public_key":"pub-key","ip":"172.16.0.2/32","ipv6":"2606:4700::2/128","allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"],"reserved":[1,2,3],"mtu":1280,"persistent_keepalive":25,"dialer_proxy":"Relay","remote_dns_resolve":true,"udp":false}`,
		},
		{
			name:     "structured ssh",
			protocol: "ssh",
			address:  "ssh.example.com",
			port:     22,
			params:   `{"username":"alice","password":"secret"}`,
		},
		{
			name:     "structured snell v3",
			protocol: "snell",
			address:  "snell.example.com",
			port:     44046,
			params:   `{"psk":"snell-psk","version":3,"obfs":"http","obfs_host":"cdn.example.com"}`,
		},
	}
	for _, tc := range structuredCases {
		t.Run(tc.name, func(t *testing.T) {
			req := customNodeReq{
				Name:     tc.name,
				Protocol: tc.protocol,
				Address:  tc.address,
				Port:     tc.port,
				Params:   json.RawMessage(tc.params),
			}
			if _, err := validateCustomNode(&req); err != nil {
				t.Fatalf("validateCustomNode(%s): %v", tc.name, err)
			}
		})
	}
}

func TestClashMetaExportAndDisplayNames(t *testing.T) {
	if got := formatProtocolDisplayName("wireguard"); got != "WireGuard" {
		t.Fatalf("formatProtocolDisplayName(wireguard) = %q", got)
	}
	if got := formatProtocolDisplayName("ssh"); got != "SSH" {
		t.Fatalf("formatProtocolDisplayName(ssh) = %q", got)
	}

	wgNode, ok := (&App{}).customNodeToNode(&model.CustomNode{
		Name: "WG Node",
		Link: "wireguard://cHJpdmF0ZS1rZXk=@wg.example.com:51820?public-key=cHVibGljLWtleQ%3D%3D&ip=172.16.0.2%2F32&dns=1.1.1.1,8.8.8.8&mtu=1280&reserved=1,2,3&udp=false#WG%20Node",
	})
	if !ok {
		t.Fatal("wireguard customNodeToNode failed")
	}
	sshNode, ok := (&App{}).customNodeToNode(&model.CustomNode{
		Name: "SSH Node",
		Link: "ssh://alice:secret@ssh.example.com:22#SSH%20Node",
	})
	if !ok {
		t.Fatal("ssh customNodeToNode failed")
	}
	snellNode, ok := (&App{}).customNodeToNode(&model.CustomNode{
		Name: "Snell v3",
		Link: "snell://snell-psk@snell.example.com:44046?version=3&obfs=http&obfs-host=cdn.example.com#Snell%20v3",
	})
	if !ok {
		t.Fatal("snell customNodeToNode failed")
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	(&App{}).writeClashNodes(ctx, []node{wgNode, sshNode, snellNode})

	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(recorder.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal clash YAML: %v\n%s", err, recorder.Body.String())
	}
	if len(doc.Proxies) != 3 {
		t.Fatalf("proxies count = %d, want 3:\n%s", len(doc.Proxies), recorder.Body.String())
	}

	wg := doc.Proxies[0]
	if wg["type"] != "wireguard" || wg["ip"] != "172.16.0.2/32" || wg["private-key"] != "cHJpdmF0ZS1rZXk=" ||
		wg["public-key"] != "cHVibGljLWtleQ==" || wg["udp"] != false ||
		!reflect.DeepEqual(wg["allowed-ips"], []any{"0.0.0.0/0"}) {
		t.Fatalf("clash wireguard = %#v", wg)
	}
	ssh := doc.Proxies[1]
	if ssh["type"] != "ssh" || ssh["username"] != "alice" || ssh["password"] != "secret" {
		t.Fatalf("clash ssh = %#v", ssh)
	}
	snell := doc.Proxies[2]
	obfsOpts, _ := snell["obfs-opts"].(map[string]any)
	if snell["type"] != "snell" || snell["psk"] != "snell-psk" || snell["version"] != uint64(3) ||
		obfsOpts["mode"] != "http" || obfsOpts["host"] != "cdn.example.com" {
		t.Fatalf("clash snell = %#v", snell)
	}

	// nodeParams checks
	if p := nodeParams(wgNode); p["IP"] != "172.16.0.2/32" || p["公钥"] != "cHVibGljLWtleQ==" || p["MTU"] != "1280" {
		t.Fatalf("wireguard nodeParams = %#v", p)
	}
	if p := nodeParams(sshNode); p["用户名"] != "alice" || p["密码"] != "secret" {
		t.Fatalf("ssh nodeParams = %#v", p)
	}
	if p := nodeParams(snellNode); p["版本"] != "v3" || p["PSK"] != "snell-psk" || p["混淆"] != "http" || p["混淆域名"] != "cdn.example.com" {
		t.Fatalf("snell nodeParams = %#v", p)
	}

	// writeSingbox skips wireguard/ssh/snell-v3 cleanly without dropping valid nodes.
	socksNode := node{name: "SOCKS", server: "socks.example.com", port: 1080, typ: "socks"}
	sbRecorder := httptest.NewRecorder()
	sbCtx, _ := gin.CreateTestContext(sbRecorder)
	(&App{}).writeSingbox(sbCtx, []node{wgNode, sshNode, snellNode, socksNode})
	var sbCfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRecorder.Body.Bytes(), &sbCfg); err != nil {
		t.Fatalf("unmarshal singbox json: %v", err)
	}
	var types []string
	for _, ob := range sbCfg.Outbounds {
		if typ, _ := ob["type"].(string); typ != "" {
			types = append(types, typ)
		}
	}
	if strings.Contains(sbRecorder.Body.String(), `"wireguard"`) || strings.Contains(sbRecorder.Body.String(), `"ssh"`) || strings.Contains(sbRecorder.Body.String(), `"snell"`) {
		t.Fatalf("sing-box output must skip unsupported protocols: %s", sbRecorder.Body.String())
	}
	if len(types) != 4 || types[2] != "socks" {
		t.Fatalf("sing-box outbounds = %v", types)
	}
}

func TestRoutingTargetsExcludeWireGuardAndSSH(t *testing.T) {
	db := testDB(t)
	srv := model.Server{Name: "srv", Address: "srv.example.com", AgentToken: "tok", ConfigMode: model.ConfigModeManaged}
	mustCreate(t, db, &srv)

	wgNode := model.CustomNode{
		Name: "WG", Protocol: "wireguard", Address: "wg.example.com", Port: 51820, Enabled: true,
		Params: model.JSONText(`{"private_key":"priv","public_key":"pub","ip":"10.0.0.2/32"}`),
	}
	sshNode := model.CustomNode{
		Name: "SSH", Protocol: "ssh", Address: "ssh.example.com", Port: 22, Enabled: true,
		Params: model.JSONText(`{"username":"alice","password":"secret"}`),
	}
	socksNode := model.CustomNode{
		Name: "SOCKS", Protocol: "socks", Address: "socks.example.com", Port: 1080, Enabled: true,
	}
	mustCreate(t, db, &wgNode)
	mustCreate(t, db, &sshNode)
	mustCreate(t, db, &socksNode)

	app := &App{db: db}
	router := gin.New()
	router.GET("/routing-nodes", app.listRoutingNodes)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/routing-nodes", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("listRoutingNodes status = %d: %s", w.Code, w.Body.String())
	}
	var listRes struct {
		Nodes []struct {
			Tag  string `json:"tag"`
			Type string `json:"type"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Nodes) != 1 || listRes.Nodes[0].Tag != routingNodeTag(socksNode.ID) {
		t.Fatalf("routing nodes should only include socks: %+v", listRes.Nodes)
	}

	for _, id := range []uint{wgNode.ID, sshNode.ID} {
		tag := routingNodeTag(id)
		if err := app.validateRule(db, srv.ID, json.RawMessage(`{}`), tag); err == nil {
			t.Fatalf("validateRule unexpectedly accepted %s", tag)
		}
		if _, err := app.validateForwardOutbound(db, srv.ID, tag); err == nil {
			t.Fatalf("validateForwardOutbound unexpectedly accepted %s", tag)
		}
		if err := (singbox.InboundSettings{}).ValidateClientOutbound("wireguard"); err == nil {
			t.Fatal("ValidateClientOutbound should reject wireguard")
		}
	}
	if err := app.validateRule(db, srv.ID, json.RawMessage(`{}`), routingNodeTag(socksNode.ID)); err != nil {
		t.Fatalf("validateRule rejected valid socks node: %v", err)
	}
}
