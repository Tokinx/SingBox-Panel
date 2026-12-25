package panel

import (
	"context"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
	"gorm.io/gorm"
)

type serverSummary struct {
	ID                   uint    `json:"id"`
	Name                 string  `json:"name"`
	Address              string  `json:"address"`
	IPv6Mode             string  `json:"ipv6_mode"`
	AddressV6            string  `json:"address_v6"`
	Remark               string  `json:"remark"`
	ExpiresOn            string  `json:"expires_on"`
	TrafficQuota         uint64  `json:"traffic_quota"`
	TrafficMode          string  `json:"traffic_mode"`
	TrafficResetDay      int     `json:"traffic_reset_day"`
	Online               bool    `json:"online"`
	OS                   string  `json:"os"`
	PublicIP             string  `json:"public_ip"`
	PublicIPv6           string  `json:"public_ipv6"`
	AgentVersion         string  `json:"agent_version"`
	AgentHasUpdate       bool    `json:"agent_has_update"`
	AgentLatestVersion   string  `json:"agent_latest_version"`
	SingboxInstalled     bool    `json:"singbox_installed"`
	SingboxVersion       string  `json:"singbox_version"`
	SingboxHasUpdate     bool    `json:"singbox_has_update"`
	SingboxLatestVersion string  `json:"singbox_latest_version"`
	Load1                float64 `json:"load1"`
	MemUsed              uint64  `json:"mem_used"`
	MemTotal             uint64  `json:"mem_total"`
	TrafficAvailable     bool    `json:"traffic_available"`
	TrafficUploadRate    uint64  `json:"traffic_upload_rate"`
	TrafficDownloadRate  uint64  `json:"traffic_download_rate"`

	CPUPercent *float64                 `json:"cpu_percent,omitempty"`
	HostCycle  *protocol.InterfaceBytes `json:"host_cycle,omitempty"`
}

type serversSummary struct {
	Servers            []serverSummary `json:"servers"`
	UsersTotal         int64           `json:"users_total"`
	LatestAgentVersion string          `json:"latest_agent_version"`
}

func (a *App) serversSummary(ctx context.Context) (out serversSummary, err error) {
	db := a.db.WithContext(ctx)
	var rows []model.Server
	if err = db.Select("id,name,address,ipv6_mode,address_v6,remark,expires_on,traffic_reset_day,traffic_quota,traffic_mode,os,public_ip,public_ipv6,agent_version,singbox_installed,singbox_version,load1,mem_used,mem_total,traffic_available,traffic_upload_rate,traffic_download_rate").Order("id").Find(&rows).Error; err != nil {
		return
	}
	if err = applyServerOrder(db, rows); err != nil {
		return
	}
	if err = db.Model(&model.User{}).Where("role = ?", model.RoleUser).Count(&out.UsersTotal).Error; err != nil {
		return
	}
	out.LatestAgentVersion = a.latestAgentVersion()
	releases := getLatestSingboxReleases()
	out.Servers = make([]serverSummary, len(rows))
	now := time.Now().UTC()
	for i, r := range rows {
		a.hub.applyLiveMetrics(&r)
		r.Online = a.hub.IsOnline(r.ID)
		if !r.Online {
			r.TrafficUploadRate, r.TrafficDownloadRate = 0, 0
		}
		if agentHasUpdate(r.AgentVersion, out.LatestAgentVersion) {
			r.AgentHasUpdate = true
			r.AgentLatestVersion = out.LatestAgentVersion
		}
		if r.SingboxInstalled && r.SingboxVersion != "" {
			r.SingboxHasUpdate, r.SingboxLatestVersion = checkSingboxUpdate(r.SingboxVersion, releases)
		}
		out.Servers[i] = serverSummary{
			ID:                   r.ID,
			Name:                 r.Name,
			Address:              r.Address,
			IPv6Mode:             r.IPv6Mode,
			AddressV6:            r.AddressV6,
			Remark:               r.Remark,
			ExpiresOn:            r.ExpiresOn,
			TrafficResetDay:      r.TrafficResetDay,
			TrafficQuota:         r.TrafficQuota,
			TrafficMode:          r.TrafficMode,
			Online:               r.Online,
			OS:                   r.OS,
			PublicIP:             r.PublicIP,
			PublicIPv6:           r.PublicIPv6,
			AgentVersion:         r.AgentVersion,
			AgentHasUpdate:       r.AgentHasUpdate,
			AgentLatestVersion:   r.AgentLatestVersion,
			SingboxInstalled:     r.SingboxInstalled,
			SingboxVersion:       r.SingboxVersion,
			SingboxHasUpdate:     r.SingboxHasUpdate,
			SingboxLatestVersion: r.SingboxLatestVersion,
			Load1:                r.Load1,
			MemUsed:              r.MemUsed,
			MemTotal:             r.MemTotal,
			TrafficAvailable:     r.TrafficAvailable,
			TrafficUploadRate:    r.TrafficUploadRate,
			TrafficDownloadRate:  r.TrafficDownloadRate,
		}
	}
	err = a.fillSummaryUsage(db, out.Servers, now)
	return
}

// Prefer unflushed host counters. Read only daily totals for missing or stale
// snapshots in one batch, applying each server's own UTC reset boundary.
func (a *App) fillSummaryUsage(db *gorm.DB, servers []serverSummary, now time.Time) error {
	type pending struct {
		row   *serverSummary
		start time.Time
	}
	missing := make(map[uint]pending)
	var ids []uint
	earliest := now
	for i := range servers {
		s := &servers[i]
		start, _ := trafficCycleBounds(now, s.TrafficResetDay)
		if host := a.hub.currentHost(s.ID, now); s.Online && host != nil {
			s.CPUPercent = host.CPUPercent
			if c := host.Cycle; c != nil && c.Start.Equal(start) && c.Host != nil {
				s.HostCycle = c.Host
				continue
			}
		}
		if start.Before(earliest) {
			earliest = start
		}
		missing[s.ID] = pending{s, start}
		ids = append(ids, s.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	var days []model.HostTrafficDay
	if err := db.Select("server_id", "bucket", "upload", "download").
		Where("server_id IN ? AND bucket >= ? AND bucket <= ?", ids, earliest, now).Find(&days).Error; err != nil {
		return err
	}
	for _, day := range days {
		target := missing[day.ServerID]
		if day.Bucket.Before(target.start) {
			continue
		}
		if target.row.HostCycle == nil {
			target.row.HostCycle = &protocol.InterfaceBytes{}
		}
		target.row.HostCycle.Upload += day.Upload
		target.row.HostCycle.Download += day.Download
	}
	return nil
}
