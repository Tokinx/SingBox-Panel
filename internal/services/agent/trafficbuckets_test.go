package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func TestOfflineTrafficKeepsUTCResetBoundary(t *testing.T) {
	s := newTrafficSampler()
	reset := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s.ingest("api", clashTrafficResponse{}, reset.Add(-2*time.Minute))
	s.ingest("api", clashTrafficResponse{UploadTotal: 1000}, reset.Add(-time.Minute))
	s.ingest("api", clashTrafficResponse{UploadTotal: 1200}, reset.Add(time.Minute))
	report := s.accountingSnapshot().Report
	var before, after uint64
	for _, b := range report.Buckets {
		if b.Time < reset.Unix() {
			before += b.Upload
		} else {
			after += b.Upload
		}
	}
	if before != 1000 || after != 200 {
		t.Fatalf("usage before/after reset = %d/%d", before, after)
	}
	s.available = false
	if snap := s.accountingSnapshot(); !snap.Unavailable || snap.Report != report {
		t.Fatal("API failure lost the pending batch")
	}
}

func TestLateUserIdentityPreservesOriginalBucket(t *testing.T) {
	s := newTrafficSampler()
	reset := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s.ingest("api", clashTrafficResponse{}, reset.Add(-2*time.Minute))
	s.observeConnection("c", "in", "", [2]uint64{100, 200}, false, reset.Add(-time.Minute))
	s.observeConnection("c", "in", "alice", [2]uint64{120, 240}, false, reset.Add(time.Minute))
	report := s.accountingSnapshot().Report
	var before, after uint64
	for _, b := range report.Buckets {
		for _, u := range b.Users {
			if b.Time < reset.Unix() {
				before += u.Upload
			} else {
				after += u.Upload
			}
		}
	}
	if before != 100 || after != 20 {
		t.Fatalf("user usage before/after reset = %d/%d", before, after)
	}
}

func BenchmarkAccountingSnapshot(b *testing.B) {
	s := newTrafficSampler()
	s.available, s.haveSample = true, true
	s.bucket(time.Now()).Upload = 1
	s.accountingSnapshot()
	for i := 0; i < 4096; i++ {
		key := userTrafficKey{"in", fmt.Sprint(i)}
		s.pendingUsers[key] = protocol.UserTrafficSnapshot{Inbound: key.inbound, User: key.user, Upload: 1}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s.accountingSnapshot().Report == nil {
			b.Fatal("missing retry")
		}
	}
}

func TestTrafficSchedule(t *testing.T) {
	s := newTrafficSampler()
	now := time.Unix(1800000000, 0)
	s.lastFreeze = now
	s.available, s.haveSample, s.peakUpload = true, true, 9
	s.bucket(now).Upload = 1
	tick := func(seconds int, reconnect bool) *protocol.TrafficSnapshot {
		return s.scheduledSnapshot(now.Add(time.Duration(seconds)*time.Second), 15*time.Second, reconnect)
	}
	if snap := tick(3, false); snap.Report != nil || snap.PeakUploadRate != 9 || s.peakUpload != 9 {
		t.Fatal("early freeze or missing peak")
	}
	r := tick(15, false).Report
	if r == nil {
		t.Fatal("missing batch")
	}
	for _, at := range []int{18, 24, 36, 51, 66} {
		if at > 18 && tick(at-3, false).Report != nil {
			t.Fatal("early retry", at)
		}
		if tick(at, false).Report != r {
			t.Fatal("missed retry", at)
		}
	}
	if tick(67, true).Report != r {
		t.Fatal("reconnect")
	}
	s.acknowledgeReport(protocol.TrafficAck{Session: r.Session, Sequence: r.Sequence})
	s.bucket(now)
	if tick(68, false).Report != nil {
		t.Fatal("idle batch")
	}
	s.lastFreeze = now.Add(67 * time.Second)
	s.bucket(now).Upload = 3
	if tick(68, false).Report == nil {
		t.Fatal("completed UTC minute")
	}
	s = newTrafficSampler()
	s.lastFreeze = now
	for i := range 2048 {
		s.addUserBucket(now, userTrafficKey{"in", fmt.Sprint(i)}, [2]uint64{1, 0})
	}
	if tick(1, false).Report == nil {
		t.Fatal("detail threshold")
	}
}
