package agent

import (
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type collectedTrafficBucket struct {
	protocol.TrafficTimeBucket
	ports map[string]protocol.PortTrafficSnapshot
	users map[userTrafficKey]protocol.UserTrafficSnapshot
}

// Callers hold s.mu. Collection runs regardless of panel connectivity.
func (s *trafficSampler) bucket(now time.Time) *collectedTrafficBucket {
	if s.buckets == nil {
		s.buckets = make(map[int64]*collectedTrafficBucket)
	}
	key := now.UTC().Truncate(time.Minute).Unix()
	b := s.buckets[key]
	if b == nil {
		b = &collectedTrafficBucket{TrafficTimeBucket: protocol.TrafficTimeBucket{Time: key},
			ports: make(map[string]protocol.PortTrafficSnapshot), users: make(map[userTrafficKey]protocol.UserTrafficSnapshot)}
		s.buckets[key] = b
	}
	return b
}

func (s *trafficSampler) addPortBucket(now time.Time, inbound string, delta [2]uint64) {
	s.stateGen++
	b := s.bucket(now)
	p := b.ports[inbound]
	p.Inbound = inbound
	p.Upload += delta[0]
	p.Download += delta[1]
	b.ports[inbound] = p
}

func (s *trafficSampler) addUserBucket(now time.Time, key userTrafficKey, delta [2]uint64) {
	s.stateGen++
	b := s.bucket(now)
	u := b.users[key]
	u.Inbound, u.User = key.inbound, key.user
	u.Upload += delta[0]
	u.Download += delta[1]
	b.users[key] = u
}

// accountingSnapshot freezes one bounded batch, leaving newly collected
// bytes in separate buckets. Successful socket writes do not drain it: only
// the panel's post-commit receipt can do that, even after a reconnect.
func (s *trafficSampler) accountingSnapshot() *protocol.TrafficSnapshot {
	return s.accountingAt(time.Now())
}

func (s *trafficSampler) accountingAt(now time.Time) *protocol.TrafficSnapshot {
	if s.path != "" {
		return s.persist(now, true, false)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := s.buildLiveSnapshotLocked()
	if s.report == nil && len(s.buckets) > 0 {
		if s.accountingSession == "" {
			s.accountingSession = uuid.NewString()
		}
		keys := make([]int64, 0, len(s.buckets))
		for key := range s.buckets {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		if len(keys) > 128 {
			keys = keys[:128]
		}
		s.reportSequence++
		s.report = &protocol.TrafficReport{Session: s.accountingSession, Sequence: s.reportSequence}
		entries := 0
		for _, key := range keys {
			b := s.buckets[key]
			out := b.TrafficTimeBucket
			for tag, p := range b.ports {
				if entries >= 4096 {
					break
				}
				out.Ports = append(out.Ports, p)
				delete(b.ports, tag)
				entries++
			}
			for key, u := range b.users {
				if entries >= 4096 {
					break
				}
				out.Users = append(out.Users, u)
				delete(b.users, key)
				entries++
			}
			sort.Slice(out.Ports, func(i, j int) bool { return out.Ports[i].Inbound < out.Ports[j].Inbound })
			sort.Slice(out.Users, func(i, j int) bool {
				if out.Users[i].Inbound != out.Users[j].Inbound {
					return out.Users[i].Inbound < out.Users[j].Inbound
				}
				return out.Users[i].User < out.Users[j].User
			})
			s.report.Buckets = append(s.report.Buckets, out)
			// A very busy minute can span multiple reports. Its node total is
			// emitted once; remaining port/user rows keep the same UTC timestamp.
			b.TrafficTimeBucket = protocol.TrafficTimeBucket{Time: key}
			if len(b.ports) == 0 && len(b.users) == 0 {
				delete(s.buckets, key)
			}
			if entries >= 4096 {
				break
			}
		}
		// These aggregate mirrors are retained for rate-window bookkeeping;
		// the immutable report above now owns all timestamped accounting bytes.
		clear(s.pendingPorts)
		clear(s.pendingUsers)
		s.peakUpload, s.peakDownload = 0, 0
	}

	snapshot.Report = s.report

	return snapshot
}

func (s *trafficSampler) acknowledgeReport(ack protocol.TrafficAck) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unsynced && s.report != nil && s.report.Session == ack.Session && s.report.Sequence == ack.Sequence {
		s.ackedSequence = ack.Sequence
		s.stateGen++
		s.metadataDirty = true
		s.report = nil
		s.retryDelay = 0
		s.retryAt = time.Time{}
	}
}

func (s *trafficSampler) liveSnapshot() *protocol.TrafficSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buildLiveSnapshotLocked()
}

func (s *trafficSampler) hasPendingReport() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.report != nil
}

func (s *trafficSampler) shouldFreezeReport(now time.Time, interval time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.report != nil {
		return false
	}
	minute := now.UTC().Truncate(time.Minute).Unix()
	entries := 0
	for k, b := range s.buckets {
		if !b.hasBytes() {
			if k < minute {
				delete(s.buckets, k)
			}
			continue
		}
		entries += len(b.ports) + len(b.users)
		if interval == 0 || k < minute || entries >= 2048 || now.Sub(s.lastFreeze) >= interval {
			return true
		}
	}
	return false
}

// Retry only the existing batch. An ACK racing this tick must not force
// an early freeze of the next minute.
func (s *trafficSampler) scheduledSnapshot(now time.Time, interval time.Duration, reconnect bool) *protocol.TrafficSnapshot {
	s.mu.Lock()
	retrySync := s.unsynced
	if s.report != nil && !retrySync {
		snap := s.buildLiveSnapshotLocked()
		if reconnect || interval == 0 || !now.Before(s.retryAt) {
			snap.Report = s.report
			if reconnect {
				s.retryDelay = 0
			}
			s.scheduleRetryLocked(now)
		}
		s.mu.Unlock()
		return snap
	}
	s.mu.Unlock()
	if !retrySync && !s.shouldFreezeReport(now, interval) {
		return s.liveSnapshot()
	}
	snap := s.accountingAt(now)
	s.mu.Lock()
	if snap.Report != nil && s.report == snap.Report {
		s.lastFreeze = now
		s.scheduleRetryLocked(now)
	}
	s.mu.Unlock()
	return snap
}

func (s *trafficSampler) scheduleRetryLocked(now time.Time) {
	s.retryDelay = min(15*time.Second, max(3*time.Second, 2*s.retryDelay))
	s.retryAt = now.Add(s.retryDelay)
}

func (b *collectedTrafficBucket) hasBytes() bool {
	if b.Upload != 0 || b.Download != 0 {
		return true
	}
	for _, v := range b.ports {
		if v.Upload != 0 || v.Download != 0 {
			return true
		}
	}
	for _, v := range b.users {
		if v.Upload != 0 || v.Download != 0 {
			return true
		}
	}
	return false
}
