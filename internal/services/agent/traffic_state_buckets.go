package agent

import (
	"encoding/json"
	"errors"
	"log"
	"sort"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func (b *collectedTrafficBucket) rows() protocol.TrafficTimeBucket {
	out := b.TrafficTimeBucket
	for _, p := range b.ports {
		out.Ports = append(out.Ports, p)
	}
	for _, u := range b.users {
		out.Users = append(out.Users, u)
	}
	return out
}

// Merge older bytes without overwriting newer connection gauges.
func (s *trafficSampler) mergeBucket(src protocol.TrafficTimeBucket) {
	existing := s.buckets[src.Time] != nil
	b := s.bucket(time.Unix(src.Time, 0))
	if !existing {
		b.TCPConnections, b.UDPConnections = src.TCPConnections, src.UDPConnections
	}
	b.Upload += src.Upload
	b.Download += src.Download
	b.UploadRate = max(b.UploadRate, src.UploadRate)
	b.DownloadRate = max(b.DownloadRate, src.DownloadRate)
	for _, p := range src.Ports {
		v := b.ports[p.Inbound]
		v.Inbound = p.Inbound
		v.Upload += p.Upload
		v.Download += p.Download
		v.UploadRate = max(v.UploadRate, p.UploadRate)
		v.DownloadRate = max(v.DownloadRate, p.DownloadRate)
		b.ports[v.Inbound] = v
	}
	for _, u := range src.Users {
		key := userTrafficKey{u.Inbound, u.User}
		v := b.users[key]
		v.Inbound, v.User = u.Inbound, u.User
		v.Upload += u.Upload
		v.Download += u.Download
		b.users[key] = v
	}
}

// The immutable in-flight batch is never eligible for eviction. Limit
// whole minutes, oldest first, even when a single minute exceeds the cap.
func (d *trafficState) encode(buckets map[int64]*collectedTrafficBucket) ([]byte, error) {
	keys := make([]int64, 0, len(buckets))
	entries := 0
	for k, b := range buckets {
		keys = append(keys, k)
		entries += len(b.ports) + len(b.users)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	initial := len(keys)
	for len(keys) > maxPendingBuckets || entries > maxPendingEntries {
		b := buckets[keys[0]]
		entries -= len(b.ports) + len(b.users)
		delete(buckets, keys[0])
		keys = keys[1:]
	}
	for _, key := range keys {
		d.Pending = append(d.Pending, buckets[key].rows())
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateFileBytes {
		size := len(data)
		for size > maxStateFileBytes && len(d.Pending) > 0 {
			b := d.Pending[0]
			raw, err := json.Marshal(b)
			if err != nil {
				return nil, err
			}
			size -= len(raw)
			if len(d.Pending) > 1 {
				size--
			}
			delete(buckets, b.Time)
			d.Pending = d.Pending[1:]
		}
		data, err = json.Marshal(d)
	}
	if initial > len(d.Pending) {
		log.Printf("traffic: evicted %d oldest pending minutes at state capacity", initial-len(d.Pending))
	}
	if len(data) > maxStateFileBytes {
		return nil, errors.New("traffic batch exceeds state file limit")
	}
	return data, err
}
