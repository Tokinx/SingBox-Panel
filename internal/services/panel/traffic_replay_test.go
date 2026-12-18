package panel

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

// The agent's restart test checks the file-to-report round trip. Exercise the
// other side with a new authenticated socket for each delivery, including an
// ACK lost after the first commit.
func TestTrafficReplayAfterLostReceipt(t *testing.T) {
	f := newUserTrafficFixture(t, model.ConfigModeManaged)
	app := &App{db: f.db, hub: NewHub(f.db)}
	router := gin.New()
	router.GET("/api/agent/ws", app.handleAgentWS)
	server := httptest.NewServer(router)
	defer server.Close()
	reset := time.Date(2025, 10, 1, 0, 0, 0, 0, time.UTC)
	snap := timestampedFixtureReport(f, reset)
	register, err := protocol.NewEnvelope(protocol.EvtRegister, "", protocol.RegisterEvt{})
	if err != nil {
		t.Fatal(err)
	}
	event, err := protocol.NewEnvelope(protocol.EvtTraffic, "", protocol.TrafficEvt{Traffic: snap})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/api/agent/ws", http.Header{"Authorization": {"Bearer " + f.server.AgentToken}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if resp.Header.Get("X-SingBox-Panel-Server-ID") != strconv.Itoa(int(f.server.ID)) {
			t.Fatal("wrong node binding")
		}
		if err := conn.WriteJSON(register); err != nil {
			t.Fatal(err)
		}
		if err := conn.WriteJSON(event); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var env protocol.Envelope
		if err := conn.ReadJSON(&env); err != nil {
			t.Fatal(err)
		}
		var ack protocol.TrafficAck
		if env.Type != protocol.EvtTrafficAck || env.Decode(&ack) != nil || ack.Session != snap.Report.Session || ack.Sequence != snap.Report.Sequence {
			t.Fatal("wrong commit receipt")
		}
		var node model.Server
		if err := f.db.First(&node, f.server.ID).Error; err != nil || node.TrafficUpload != 1200 {
			t.Fatal("delivery", i, "total", node.TrafficUpload, err)
		}
		conn.Close()
	}
}
