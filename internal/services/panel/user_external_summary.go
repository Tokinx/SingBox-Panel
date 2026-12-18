package panel

import (
	"sort"

	"github.com/tokinx/singbox-panel/internal/domain/model"
)

type externalSummary struct {
	allCount int
	// Positions are in (sort_order, id) order. An exclusion can change
	// which occurrence breaks a tie between equally sized groups.
	allGroups map[string][]int
	users     map[uint]*externalDelta
}

type externalDelta struct {
	count    int
	groups   map[string]groupRank
	excluded map[int]bool
}

type groupRank struct {
	count, first int
}

func summarizeExternalNodes(nodes []model.CustomNode) externalSummary {
	s := externalSummary{allGroups: map[string][]int{}, users: map[uint]*externalDelta{}}
	for pos, n := range nodes {
		group := n.Group
		if group == "" {
			group = "未分组"
		}
		ids, delta := n.UserIDs, 1
		if n.AllUsers {
			s.allCount++
			if n.Enabled {
				s.allGroups[group] = append(s.allGroups[group], pos)
			}
			ids, delta = n.ExcludedUserIDs, -1
		}
		for _, id := range normalizedIDs(ids) {
			d := s.users[id]
			if d == nil {
				d = &externalDelta{groups: map[string]groupRank{}, excluded: map[int]bool{}}
				s.users[id] = d
			}
			// Disabled nodes still count toward assigned nodes, but have no badge.
			d.count += delta
			if !n.Enabled {
				continue
			}
			rank := d.groups[group]
			rank.count += delta
			if n.AllUsers {
				d.excluded[pos] = true
			} else if rank.first == 0 {
				rank.first = pos + 1
			}
			d.groups[group] = rank
		}
	}
	return s
}

func (s externalSummary) forUser(id uint) (int, []string) {
	d := s.users[id]
	if d == nil {
		d = &externalDelta{}
	}
	ranks := make(map[string]groupRank, len(s.allGroups)+len(d.groups))
	for name, r := range d.groups {
		ranks[name] = r
	}
	for name, positions := range s.allGroups {
		r := ranks[name]
		r.count += len(positions)
		for _, pos := range positions {
			if !d.excluded[pos] {
				if r.first == 0 || pos+1 < r.first {
					r.first = pos + 1
				}
				break
			}
		}
		ranks[name] = r
	}
	groups := make([]string, 0, len(ranks))
	for name, r := range ranks {
		if r.count > 0 {
			groups = append(groups, name)
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		a, b := ranks[groups[i]], ranks[groups[j]]
		if a.count != b.count {
			return a.count > b.count
		}
		return a.first < b.first
	})
	return s.allCount + d.count, groups
}
