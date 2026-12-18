package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

const stateURL = "wss://panel.example.test/api/agent/ws"
const stateToken = "synthetic-state-secret"

func restored(path string) *trafficSampler {
	s := newTrafficSampler()
	s.openState(path, stateURL, stateToken)
	return s
}

func diskBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(stateToken)) {
		t.Fatal("plaintext credential")
	}
	return data
}
func receipt(r *protocol.TrafficReport) protocol.TrafficAck {
	return protocol.TrafficAck{Session: r.Session, Sequence: r.Sequence}
}

func TestStateRestartAcrossUTCReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "state.json")
	s := restored(path)
	reset := time.Date(2025, 10, 1, 0, 0, 0, 0, time.UTC)
	s.ingest("api", clashTrafficResponse{}, reset.Add(-2*time.Minute))
	s.ingest("api", clashTrafficResponse{UploadTotal: 1000}, reset.Add(-time.Minute))
	s.ingest("api", clashTrafficResponse{UploadTotal: 1200}, reset.Add(time.Minute))
	s.checkpoint(s.lastWrite.Add(15*time.Second), false)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("file permissions", err)
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("directory permissions", err)
	}
	s = restored(path)
	if s.haveSample || s.lastUpload != 0 {
		t.Fatal("restored live baseline")
	}
	r := s.accountingSnapshot().Report
	if r == nil || r.Sequence != 1 {
		t.Fatal("no first report")
	}
	var before, after uint64
	for _, b := range r.Buckets {
		switch b.Time {
		case reset.Add(-time.Minute).Unix():
			before += b.Upload
		case reset.Add(time.Minute).Unix():
			after += b.Upload
		}
	}
	if before != 1000 || after != 200 {
		t.Fatal(before, after)
	}
	s = restored(path)
	if got := s.accountingSnapshot().Report; !reflect.DeepEqual(got, r) {
		t.Fatal("restart changed immutable report")
	}
	old := diskBytes(t, path)
	s.acknowledgeReport(receipt(r))
	if s.ackedSequence != 1 || s.report != nil || !bytes.Equal(old, diskBytes(t, path)) {
		t.Fatal("ACK must be memory-only")
	}
	s.checkpoint(s.lastWrite.Add(15*time.Second), true)
	s = restored(path)
	if s.report != nil || s.ackedSequence != 1 || s.reportSequence != 1 {
		t.Fatal("idle ACK checkpoint")
	}
	s.addPortBucket(reset, "in", [2]uint64{1, 0})
	next := s.accountingSnapshot().Report
	if next.Sequence != 2 || next.Session != r.Session {
		t.Fatal("sequence not resumed")
	}
	s.acknowledgeReport(receipt(next))
	s.FlushState()
	if s = restored(path); s.ackedSequence != 2 || s.report != nil {
		t.Fatal("exit ACK flush")
	}
}

func TestStateSplitMinuteRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := restored(path)
	now := time.Now().UTC().Truncate(time.Minute)
	s.bucket(now).Upload = 4100
	for i := range 4100 {
		s.addUserBucket(now, userTrafficKey{"in", fmt.Sprint(i)}, [2]uint64{1, 0})
	}
	r := s.accountingSnapshot().Report
	if len(r.Buckets) != 1 || len(r.Buckets[0].Users) != 4096 {
		t.Fatal("wrong first split")
	}
	s = restored(path)
	if !reflect.DeepEqual(s.report, r) {
		t.Fatal("changed first part")
	}
	s.acknowledgeReport(receipt(r))
	r2 := s.accountingSnapshot().Report
	if len(r2.Buckets) != 1 || r2.Buckets[0].Time != now.Unix() || r2.Buckets[0].Upload != 0 || len(r2.Buckets[0].Users) != 4 {
		t.Fatal("wrong remainder")
	}
	seen := map[string]bool{}
	for _, part := range []*protocol.TrafficReport{r, r2} {
		for _, u := range part.Buckets[0].Users {
			seen[u.User] = true
		}
	}
	if len(seen) != 4100 {
		t.Fatal("lost identities")
	}
}

func TestStateIdentity(t *testing.T) {
	for _, tc := range []struct {
		initial, header, url, token string
		keep                        bool
	}{
		{"42", "42", stateURL, stateToken, true}, {"", "", stateURL, stateToken, true}, {"", "bad", stateURL, stateToken, true}, {"", "42", stateURL, stateToken, true},
		{"42", "", stateURL, stateToken, false}, {"42", "43", stateURL, stateToken, false}, {"42", "bad", stateURL, stateToken, false}, {"42", "0", stateURL, stateToken, false}, {"42", "+42", stateURL, stateToken, false},
		{"42", "42", stateURL + "2", stateToken, false}, {"42", "42", stateURL, "changed", false},
	} {
		path := filepath.Join(t.TempDir(), "state")
		s := restored(path)
		s.bindServer(tc.initial)
		s.addPortBucket(time.Now(), "in", [2]uint64{1, 0})
		r := s.accountingSnapshot().Report
		s.addPortBucket(time.Now(), "in", [2]uint64{2, 0})
		s.FlushState()
		s = newTrafficSampler()
		s.openState(path, tc.url, tc.token)
		s.bindServer(tc.header)
		_, err := os.Stat(path)
		if tc.keep {
			if err != nil || !reflect.DeepEqual(r, s.report) || len(s.buckets) != 1 {
				t.Fatal("lost valid state", tc.header)
			}
		} else if !os.IsNotExist(err) || s.report != nil || len(s.buckets) != 0 || s.reportSequence != 0 || s.accountingSession == r.Session {
			t.Fatal("stale node state", tc.header)
		}
	}
}

func TestStateQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := restored(path)
	s.addPortBucket(time.Now(), "in", [2]uint64{1, 2})
	r := s.accountingSnapshot().Report
	data := diskBytes(t, path)
	stamp := []byte(fmt.Sprint(r.Buckets[0].Time))
	tmp := filepath.Join(filepath.Dir(path), ".traffic-state-stale.tmp")
	if err := os.WriteFile(tmp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for i, raw := range [][]byte{[]byte("{"), bytes.Replace(data, []byte(r.Session), []byte("invalid"), 1), bytes.Replace(data, stamp, []byte(fmt.Sprint(r.Buckets[0].Time+1)), 1), make([]byte, maxStateFileBytes+1)} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if got := restored(path); got.report != nil || got.accountingSession == r.Session {
			t.Fatal("invalid state loaded")
		}
		files, _ := filepath.Glob(path + ".corrupt.*")
		if len(files) != min(i+1, 2) {
			t.Fatal("quarantine count", len(files))
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("not quarantined")
		}
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("stale temp")
	}
}

func TestStateENOSPC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := restored(path)
	now := time.Now().UTC().Truncate(time.Minute)
	s.reportSequence, s.ackedSequence = 6, 6
	s.addPortBucket(now, "in", [2]uint64{1, 0})
	r := s.accountingAt(now).Report
	old := diskBytes(t, path)
	s.write = func(string, []byte) (bool, error) { return false, syscall.ENOSPC }
	s.addPortBucket(now, "in", [2]uint64{10, 0})
	s.FlushState()
	if got := s.accountingAt(now).Report; got != r || got.Sequence != 7 {
		t.Fatal("durable retry blocked")
	}
	s.acknowledgeReport(receipt(r))
	now = s.nextWrite
	s.failures = 0
	s.lastWarning = time.Time{}
	entered, release := make(chan struct{}), make(chan struct{})
	s.write = func(string, []byte) (bool, error) { close(entered); <-release; return false, syscall.ENOSPC }
	result := make(chan *protocol.TrafficSnapshot, 1)
	go func() { result <- s.scheduledSnapshot(now, 0, false) }()
	<-entered
	collected := make(chan struct{})
	go func() {
		s.mu.Lock()
		s.bucket(now).Download += 5
		s.stateGen++
		s.mu.Unlock()
		close(collected)
	}()
	select {
	case <-collected:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("sampling blocked on IO")
	}
	close(release)
	if snap := <-result; snap.Report != nil || snap.AccountingVersion != 2 || s.reportSequence != 7 || s.report != nil {
		t.Fatal("sent uncommitted sequence")
	}
	firstLog := s.lastWarning
	s.write = func(string, []byte) (bool, error) { return false, syscall.ENOSPC }
	for i, delay := range []int{15, 30, 60, 300} {
		if s.nextWrite.Sub(now) != time.Duration(delay)*time.Second || s.failures != i+1 {
			t.Fatal("bad delay", i)
		}
		if snap := s.scheduledSnapshot(now.Add(time.Second), 0, false); snap.Report != nil || s.failures != i+1 {
			t.Fatal("early retry")
		}
		if !bytes.Equal(old, diskBytes(t, path)) || s.lastWarning != firstLog {
			t.Fatal("file changed or repeated warning")
		}
		now = s.nextWrite
		if i < 3 {
			s.accountingAt(now)
		}
	}
	s.write = writeDurableAtomicFile
	got := s.accountingAt(now).Report
	_, ports, _ := reportUploadTotals(got)
	if got.Sequence != 8 || got.Session != r.Session || ports != 10 || !reflect.DeepEqual(restored(path).report, got) {
		t.Fatal("lost bytes or reused sequence")
	}
	var down uint64
	for _, b := range got.Buckets {
		down += b.Download
	}
	if down != 5 {
		t.Fatal("concurrent bytes lost")
	}
}

func TestStateDirectorySyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := restored(path)
	s.addPortBucket(time.Now(), "in", [2]uint64{10, 0})
	s.write = func(path string, data []byte) (bool, error) {
		renamed, err := writeDurableAtomicFile(path, data)
		if err != nil {
			t.Fatal(err)
		}
		return renamed, syscall.EIO
	}
	if s.accountingSnapshot().Report != nil || !s.unsynced || !reflect.DeepEqual(s.report, restored(path).report) {
		t.Fatal("directory sync failure diverged")
	}
	candidate := s.report
	s.acknowledgeReport(receipt(candidate))
	s.addPortBucket(time.Now(), "in", [2]uint64{5, 0})
	s.write = writeDurableAtomicFile
	if s.accountingAt(s.nextWrite).Report != candidate || len(s.buckets) != 1 {
		t.Fatal("replacement batch changed")
	}
}

func TestStateCapacity(t *testing.T) {
	for _, kind := range []string{"minutes", "entries", "bytes"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			s := restored(path)
			now := time.Now().UTC().Truncate(time.Minute)
			s.addPortBucket(now, "in", [2]uint64{1, 0})
			r := s.accountingSnapshot().Report
			old := now.Add(-maxPendingBuckets * time.Minute)
			s.addPortBucket(old, "old", [2]uint64{1, 0})
			switch kind {
			case "minutes":
				for i := 1; i < maxPendingBuckets; i++ {
					s.addPortBucket(old.Add(time.Duration(i)*time.Minute), "in", [2]uint64{1, 0})
				}
			case "entries":
				for i := 1; i < maxPendingEntries; i++ {
					s.addUserBucket(old, userTrafficKey{"in", fmt.Sprint(i)}, [2]uint64{1, 0})
				}
			case "bytes":
				s.addUserBucket(old, userTrafficKey{"in", strings.Repeat("x", maxStateFileBytes)}, [2]uint64{1, 0})
			}
			s.addPortBucket(now, "new", [2]uint64{2, 0})
			s.FlushState()
			if len(diskBytes(t, path)) > maxStateFileBytes {
				t.Fatal("oversize")
			}
			for _, got := range []*trafficSampler{s, restored(path)} {
				if got.buckets[old.Unix()] != nil || got.buckets[now.Unix()] == nil || !reflect.DeepEqual(got.report, r) {
					t.Fatal("FIFO or in-flight eviction")
				}
			}
		})
	}
}

func TestStateHandshakeBeforeActiveSession(t *testing.T) {
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, http.Header{"X-SingBox-Panel-Server-ID": {"42"}})
		if err == nil {
			conn.Close()
		}
	}))
	defer server.Close()
	c := NewClient(server.URL, stateToken, false)
	called := false
	c.OnServerIdentity = func(raw string) { called = raw == "42" && c.activeSession.Load() == 0 }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = c.connectOnce(ctx)
	if !called {
		t.Fatal("missing identity before activation")
	}
}

func TestStateCheckpointCadence(t *testing.T) {
	for _, tc := range []struct{ size, seconds int }{{0, 15}, {256 << 10, 30}, {2 << 20, 60}, {8 << 20, 60}, {8<<20 + 1, 120}} {
		s := restored(filepath.Join(t.TempDir(), "state"))
		s.size = tc.size
		due := s.lastWrite.Add(time.Duration(tc.seconds) * time.Second)
		writes := 0
		s.write = func(_ string, raw []byte) (bool, error) {
			writes++
			var d trafficState
			if err := json.Unmarshal(raw, &d); err != nil || !d.valid() {
				t.Fatal("bad checkpoint")
			}
			return true, nil
		}
		s.addPortBucket(time.Now(), "in", [2]uint64{2, 0})
		s.checkpoint(due.Add(-time.Second), false)
		if writes != 0 {
			t.Fatal("early checkpoint")
		}
		s.checkpoint(due, false)
		s.checkpoint(due.Add(time.Hour), false)
		s.checkpoint(due.Add(time.Hour), true)
		s.FlushState()
		if writes != 1 {
			t.Fatal("idle rewrites", writes)
		}
	}
}

func TestStateWriteAmplification(t *testing.T) {
	s := restored(filepath.Join(t.TempDir(), "state"))
	now := time.Date(2025, 10, 1, 0, 0, 0, 0, time.UTC)
	s.lastWrite, s.lastFreeze = now, now
	writes, total := 0, 0
	s.write = func(_ string, raw []byte) (bool, error) { writes++; total += len(raw); return true, nil }
	for i := 1; i <= 100; i++ {
		at := now.Add(time.Duration(i) * 3 * time.Second)
		s.addPortBucket(at, "in", [2]uint64{100, 0})
		snap := s.scheduledSnapshot(at, 15*time.Second, false)
		s.checkpoint(at, true)
		if snap.Report != nil {
			s.acknowledgeReport(receipt(snap.Report))
		}
	}
	if writes != 20 {
		t.Fatal("steady writes", writes)
	}
	t.Logf("100 ticks, 20 reports: %d logical state bytes", total)
	for i := 101; i <= 200; i++ {
		at := now.Add(time.Duration(i) * 3 * time.Second)
		if s.scheduledSnapshot(at, 15*time.Second, false).Report != nil {
			t.Fatal("idle report")
		}
		s.checkpoint(at, true)
	}
	if writes != 21 {
		t.Fatal("expected just one final ACK checkpoint", writes)
	}
	t.Logf("after ACK checkpoint: %d logical state bytes", total)
}

func TestStateBacklogAndConcurrentACK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := restored(path)
	now := time.Now().UTC().Truncate(time.Minute)
	s.addPortBucket(now, "in", [2]uint64{1, 0})
	r := s.accountingAt(now).Report
	s.addPortBucket(now, "in", [2]uint64{2, 0})
	s.write = func(path string, data []byte) (bool, error) {
		s.acknowledgeReport(receipt(r))
		s.mu.Lock()
		s.addPortBucket(now, "in", [2]uint64{3, 0})
		s.mu.Unlock()
		return writeDurableAtomicFile(path, data)
	}
	s.checkpoint(now.Add(15*time.Second), true)
	if s.report != nil || s.ackedSequence != 1 || s.persistedGen == s.stateGen {
		t.Fatal("checkpoint overwrote racing ACK or new traffic")
	}
	if got := restored(path); !reflect.DeepEqual(got.report, r) || got.buckets[now.Unix()].ports["in"].Upload != 2 {
		t.Fatal("ACK backlog lost on disk")
	}
	s.write = writeDurableAtomicFile
	s.FlushState()
	got := restored(path)
	if got.report != nil || got.ackedSequence != 1 || got.buckets[now.Unix()].ports["in"].Upload != 5 {
		t.Fatal("racing bytes or receipt lost")
	}
}

func TestStateRunCancellationFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	a := New(Config{PanelURL: stateURL, Token: stateToken, StateFile: path})
	a.traffic.addPortBucket(time.Now(), "in", [2]uint64{2, 0})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.Run(ctx)
	if len(restored(path).buckets) != 1 {
		t.Fatal("exit did not flush")
	}
}

func TestStateWireReplayAcrossRestart(t *testing.T) {
	upgrader := websocket.Upgrader{}
	received := make(chan *protocol.TrafficReport, 2)
	var deliveries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var env protocol.Envelope
		var evt protocol.TrafficEvt
		if conn.ReadJSON(&env) != nil || env.Type != protocol.EvtTraffic || env.Decode(&evt) != nil || evt.Traffic == nil || evt.Traffic.Report == nil {
			return
		}
		received <- evt.Traffic.Report
		if evt.Traffic.Report.Sequence != 1 {
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+stateToken {
			return
		}
		// Simulate a lost first receipt and acknowledge the replay.
		if deliveries.Add(1) == 2 {
			ack, err := protocol.NewEnvelope(protocol.EvtTrafficAck, "", receipt(evt.Traffic.Report))
			if err == nil {
				_ = conn.WriteJSON(ack)
			}
		}
	}))
	defer server.Close()
	cfg := Config{PanelURL: server.URL, Token: stateToken, StateFile: filepath.Join(t.TempDir(), "state")}
	var first *protocol.TrafficReport
	for i := range 2 {
		a := New(cfg)
		if i == 0 {
			a.traffic.addPortBucket(time.Now().Add(-time.Minute), "in", [2]uint64{10, 0})
		}
		a.client.Register = nil
		a.client.OnConnected = func() { a.reportTrafficAt(time.Now(), true) }
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		_, _ = a.client.connectOnce(ctx)
		cancel()
		select {
		case got := <-received:
			if i == 0 {
				first = got
				if !a.traffic.hasPendingReport() {
					t.Fatal("lost report on disconnect")
				}
			} else if !reflect.DeepEqual(first, got) || a.traffic.hasPendingReport() || a.traffic.ackedSequence != 1 {
				t.Fatal("restart replay or receipt mismatch")
			}
		default:
			t.Fatal("missing replay")
		}
	}
}
