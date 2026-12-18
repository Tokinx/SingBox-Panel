package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

const (
	DefaultStateFile  = "/var/lib/singbox-panel-agent/traffic-state.json"
	maxPendingBuckets = 10080
	maxPendingEntries = 100000
	maxStateFileBytes = 16 << 20
)

type trafficIdentity struct {
	URL      string `json:"panel_ws_url"`
	Hash     string `json:"token_sha256"`
	ServerID uint64 `json:"server_id"`
}
type trafficState struct {
	Version  int                          `json:"version"`
	Identity trafficIdentity              `json:"identity"`
	Session  string                       `json:"session"`
	Last     uint64                       `json:"last_sequence"`
	Acked    uint64                       `json:"acked_sequence"`
	Report   *protocol.TrafficReport      `json:"in_flight"`
	Pending  []protocol.TrafficTimeBucket `json:"pending_buckets"`
	Updated  int64                        `json:"updated_at"`
}

type trafficStore struct {
	// Always acquire persistMu before sampler.mu. Only persistMu spans file IO.
	persistMu                         sync.Mutex
	path                              string
	identity                          trafficIdentity
	write                             func(string, []byte) (bool, error)
	nextWrite, lastWarning, lastWrite time.Time
	failures, size                    int
	// Protected by sampler.mu, including during collection and ACK processing.
	stateGen, persistedGen, ackedSequence uint64
	metadataDirty, unsynced               bool
}

func (d *trafficState) valid() bool {
	id, err := uuid.Parse(d.Session)
	if err != nil || id == uuid.Nil || len(d.Session) != 36 || d.Version != 1 || d.Last >= 1<<63 || d.Acked > d.Last || len(d.Pending) > maxPendingBuckets {
		return false
	}
	validBuckets := func(bs []protocol.TrafficTimeBucket, limit int) bool {
		var previous int64
		for _, b := range bs {
			limit -= len(b.Ports) + len(b.Users)
			if b.Time <= previous || b.Time%60 != 0 || b.Time > time.Now().Add(time.Minute).Unix() || limit < 0 {
				return false
			}
			previous = b.Time
		}
		return true
	}
	if !validBuckets(d.Pending, maxPendingEntries) {
		return false
	}
	r := d.Report
	if r == nil {
		return d.Acked == d.Last
	}
	return r.Session == d.Session && r.Sequence == d.Last && d.Last == d.Acked+1 && len(r.Buckets) > 0 && len(r.Buckets) <= 128 && validBuckets(r.Buckets, 4096)
}

func (s *trafficSampler) openState(path, url, token string) {
	if path == "" {
		return
	}
	s.path, s.write, s.lastWrite = path, writeDurableAtomicFile, time.Now()
	s.identity = trafficIdentity{URL: url, Hash: fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}
	s.accountingSession = uuid.NewString()
	temps, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".traffic-state-*.tmp"))
	for _, tmp := range temps {
		_ = os.Remove(tmp)
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("traffic: cannot open state: %v", err)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxStateFileBytes+1))
	file.Close()
	if err != nil {
		log.Printf("traffic: cannot read state: %v", err)
		return
	}
	var d trafficState
	if len(raw) > maxStateFileBytes || json.Unmarshal(raw, &d) != nil || !d.valid() {
		log.Print("traffic: invalid state, quarantining")
		if err := os.Rename(path, path+".corrupt."+strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil {
			log.Printf("traffic: quarantine failed: %v", err)
			return
		}
		files, _ := filepath.Glob(path + ".corrupt.*")
		for len(files) > 2 {
			_ = os.Remove(files[0])
			files = files[1:]
		}
		return
	}
	if d.Identity.URL != url || d.Identity.Hash != s.identity.Hash {
		s.removeState()
		return
	}
	s.size = len(raw)
	s.identity = d.Identity
	s.accountingSession, s.reportSequence, s.ackedSequence, s.report = d.Session, d.Last, d.Acked, d.Report
	for _, b := range d.Pending {
		s.mergeBucket(b)
	}
}

func (s *trafficSampler) removeState() {
	log.Print("traffic: identity changed, discarding previous accounting state")
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("traffic: cannot remove previous state: %v", err)
	}
}

func (s *trafficSampler) bindServer(raw string) {
	id, err := strconv.ParseUint(raw, 10, 64)
	if raw != "" && (err != nil || id == 0 || strconv.FormatUint(id, 10) != raw) {
		log.Print("traffic: invalid server identity header")
		id = 0
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	old := s.identity.ServerID
	if old == id {
		return
	}
	s.identity.ServerID = id
	s.mu.Lock()
	s.stateGen++
	s.metadataDirty = true
	if old != 0 {
		s.buckets, s.report = nil, nil
		// A later user lookup must not attribute bytes from the previous node.
		for _, entries := range []map[string]*ledgerEntry{s.ledger, s.tombstones} {
			for _, entry := range entries {
				entry.unassigned = nil
				for i := range entry.userCounted {
					entry.userCounted[i] = entry.counted[i] - entry.baseline[i]
				}
			}
		}
		clear(s.pendingPorts)
		clear(s.pendingUsers)
		clear(s.portWindow)
		s.peakUpload, s.peakDownload = 0, 0
		s.accountingSession, s.reportSequence, s.ackedSequence = uuid.NewString(), 0, 0
		s.retryAt, s.retryDelay, s.unsynced = time.Time{}, 0, false
		s.failures, s.nextWrite = 0, time.Time{}
	}
	s.mu.Unlock()
	if old != 0 && s.path != "" {
		s.removeState()
	}
}

func checkpointInterval(size int) time.Duration {
	switch {
	case size < 256<<10:
		return 15 * time.Second
	case size < 2<<20:
		return 30 * time.Second
	case size <= 8<<20:
		return time.Minute
	default:
		return 2 * time.Minute
	}
}

func (s *trafficSampler) checkpoint(now time.Time, online bool) {
	if s.path == "" {
		return
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	if !online || s.report != nil {
		for k, b := range s.buckets {
			if k < now.UTC().Truncate(time.Minute).Unix() && !b.hasBytes() {
				delete(s.buckets, k)
			}
		}
	}
	dirty := s.stateGen != s.persistedGen
	// ACK stalls also need checkpoints. Pure live ticks never dirty the file.
	due := !online || s.report != nil || s.metadataDirty
	s.mu.Unlock()
	if dirty && due && now.Sub(s.lastWrite) >= checkpointInterval(s.size) {
		s.persistLocked(now, false, false)
	}
}

func (s *trafficSampler) FlushState() {
	if s.path != "" {
		s.persist(time.Now(), false, true)
	}
}

func (s *trafficSampler) persist(now time.Time, freeze, force bool) *protocol.TrafficSnapshot {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	return s.persistLocked(now, freeze, force)
}

func (s *trafficSampler) persistLocked(now time.Time, freeze, force bool) *protocol.TrafficSnapshot {
	s.mu.Lock()
	snap := s.buildLiveSnapshotLocked()
	if freeze && s.report != nil && !s.unsynced {
		snap.Report = s.report
		s.mu.Unlock()
		return snap
	}
	if (!force && now.Before(s.nextWrite)) || (!freeze && s.stateGen == s.persistedGen && !s.unsynced) {
		s.mu.Unlock()
		return snap
	}
	// Transfer ownership in O(1). Collection continues in a fresh map.
	// The candidate is private until the file and its directory are synced.
	gen := s.stateGen
	stage := &trafficSampler{buckets: s.buckets, accountingSession: s.accountingSession, reportSequence: s.reportSequence, report: s.report}
	s.buckets = nil
	acked := s.ackedSequence
	s.mu.Unlock()
	newBatch := freeze && stage.report == nil && len(stage.buckets) > 0
	if newBatch {
		stage.accountingSnapshot()
	}
	d := trafficState{
		Version: 1, Identity: s.identity, Session: stage.accountingSession,
		Last: stage.reportSequence, Acked: acked, Report: stage.report, Updated: now.Unix(),
	}
	data, err := d.encode(stage.buckets)
	renamed := false
	if err == nil {
		renamed, err = s.write(s.path, data)
	}
	if err != nil {
		delays := [...]time.Duration{15, 30, 60, 300}
		s.nextWrite = now.Add(delays[min(s.failures, 3)] * time.Second)
		s.failures++
		if s.lastWarning.IsZero() || now.Sub(s.lastWarning) >= 5*time.Minute {
			log.Printf("traffic: state write failed, deferring new batches: %v", err)
			s.lastWarning = now
		}
		if newBatch && !renamed {
			for _, b := range stage.report.Buckets {
				stage.mergeBucket(b)
			}
		}
	} else {
		s.lastWrite, s.size, s.nextWrite, s.failures = now, len(data), time.Time{}, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	newer := s.buckets
	s.buckets = stage.buckets
	for _, b := range newer {
		if s.buckets[b.Time] == nil {
			if s.buckets == nil {
				s.buckets = make(map[int64]*collectedTrafficBucket)
			}
			s.buckets[b.Time] = b
		} else {
			s.mergeBucket(b.rows())
			s.buckets[b.Time].TCPConnections, s.buckets[b.Time].UDPConnections = b.TCPConnections, b.UDPConnections
		}
	}
	if newBatch && (renamed || err == nil) {
		s.report, s.reportSequence = stage.report, stage.reportSequence
		s.unsynced = err != nil
		if gen == s.stateGen {
			clear(s.pendingPorts)
			clear(s.pendingUsers)
			s.peakUpload, s.peakDownload = 0, 0
		}
	}
	if err == nil {
		s.unsynced = false
		s.persistedGen = gen
		if s.stateGen == gen {
			s.metadataDirty = false
		}
		if freeze {
			snap.Report = s.report
		}
	}
	return snap
}
