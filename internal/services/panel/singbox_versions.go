package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type githubRelease struct {
	TagName    string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
}

type SingboxLatestReleases struct {
	Stable string `json:"stable"`
	Beta   string `json:"beta"`
}

const singboxReleaseCacheTTL = time.Hour

var sbReleases = &singboxReleaseCache{
	url:    "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=15",
	client: &http.Client{Timeout: 5 * time.Second},
}

type singboxReleaseCache struct {
	url    string
	client *http.Client

	mu         sync.Mutex
	latest     SingboxLatestReleases
	next       time.Time
	backoff    time.Duration
	generation uint64
	refreshing bool
}

func getLatestSingboxReleases() SingboxLatestReleases {
	return sbReleases.read(false)
}

func invalidateSingboxReleaseCache() {
	sbReleases.read(true)
}

// Forced checks bypass the success TTL but still respect upstream backoff.
func (c *singboxReleaseCache) read(force bool) SingboxLatestReleases {
	c.mu.Lock()
	defer c.mu.Unlock()
	if force && c.backoff == 0 {
		c.generation++
		c.next = time.Time{}
	}
	if !c.refreshing && !time.Now().Before(c.next) {
		c.refreshing = true
		go c.refresh(c.generation)
	}
	return c.latest
}

func (c *singboxReleaseCache) refresh(generation uint64) {
	// A transport panic must release the worker just like a failed request.
	defer func() {
		if recover() != nil {
			c.finishRefresh(generation, SingboxLatestReleases{})
		}
	}()
	for {
		next, retry := c.finishRefresh(generation, c.fetch())
		if !retry {
			return
		}
		generation = next
	}
}

// Decide whether to keep the worker and publish its result under the same lock.
func (c *singboxReleaseCache) finishRefresh(generation uint64, result SingboxLatestReleases) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case result == (SingboxLatestReleases{}):
		// Even a superseded request must respect upstream failure backoff.
		c.backoff = min(15*time.Minute, max(time.Minute, 2*c.backoff))
		c.next = time.Now().Add(c.backoff)
	case generation != c.generation:
		return c.generation, true
	default:
		c.latest = result
		c.backoff = 0
		c.next = time.Now().Add(singboxReleaseCacheTTL)
	}
	c.refreshing = false
	return 0, false
}

var singboxTag = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-(alpha|beta|rc)\.(0|[1-9][0-9]{0,8}))?$`)

func (c *singboxReleaseCache) fetch() SingboxLatestReleases {
	var empty SingboxLatestReleases
	req, err := http.NewRequest(http.MethodGet, c.url, nil)
	if err != nil {
		return empty
	}
	req.Header.Set("User-Agent", "singbox-panel")
	resp, err := c.client.Do(req)
	if err != nil {
		return empty
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return empty
	}

	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var releases []githubRelease
	if err != nil || len(body) > limit || json.Unmarshal(body, &releases) != nil {
		return empty
	}

	var result SingboxLatestReleases
	for _, rel := range releases {
		tag := strings.TrimPrefix(rel.TagName, "v")
		if !singboxTag.MatchString(tag) || rel.Prerelease != strings.Contains(tag, "-") {
			continue
		}
		if rel.Prerelease {
			if result.Beta == "" {
				result.Beta = tag
			}
		} else if result.Stable == "" {
			result.Stable = tag
		}
		if result.Stable != "" && result.Beta != "" {
			break
		}
	}
	return result
}

// compareSemver returns -1 if a < b, 0 if a == b, 1 if a > b.
// Handles semver-like strings (e.g. "1.14.0", "1.15.0-alpha.10", "1.14.0-rc.1").
// Pre-release suffixes are considered older than the bare release, and
// pre-release stages order as alpha < beta < rc.
func compareSemver(a, b string) int {
	if a == b {
		return 0
	}
	aCore, aPre := splitSemver(a)
	bCore, bPre := splitSemver(b)

	if c := compareDotted(aCore, bCore); c != 0 {
		return c
	}
	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	return comparePrerelease(aPre, bPre)
}

// comparePrerelease compares dot-separated pre-release identifiers. Numeric
// identifiers compare numerically; the stage names sing-box publishes compare
// as alpha < beta < rc (other names fall back to string order). Numeric
// identifiers sort before names, and a shorter list sorts first, per semver.
func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if c := comparePrereleaseIdent(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

var prereleaseStageRank = map[string]int{"alpha": 1, "beta": 2, "rc": 3}

func comparePrereleaseIdent(a, b string) int {
	na, errA := strconv.Atoi(a)
	nb, errB := strconv.Atoi(b)
	switch {
	case errA == nil && errB == nil:
		return cmpInt(na, nb)
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	ra, rb := prereleaseStageRank[strings.ToLower(a)], prereleaseStageRank[strings.ToLower(b)]
	if ra != 0 && rb != 0 {
		return cmpInt(ra, rb)
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func splitSemver(v string) (core, pre string) {
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func compareDotted(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

// checkSingboxUpdate reports whether a newer sing-box should be offered.
// Stable installs are only ever offered a newer stable release. Pre-release
// installs are offered a newer stable release first (e.g. 1.14.0-beta.17 →
// 1.14.2), otherwise a newer pre-release of the SAME minor line only — never a
// jump to the next minor's alpha, whose config schema the panel may not yet
// support (sing-box 1.15 alphas reject options 1.14 merely deprecated).
func checkSingboxUpdate(installedVersion string, releases SingboxLatestReleases) (hasUpdate bool, latestVersion string) {
	if installedVersion == "" {
		return false, ""
	}
	cleanInstalled := strings.TrimPrefix(installedVersion, "v")
	core, pre := splitSemver(cleanInstalled)

	if releases.Stable != "" && compareSemver(cleanInstalled, releases.Stable) < 0 {
		return true, releases.Stable
	}
	if pre != "" && releases.Beta != "" {
		betaCore, _ := splitSemver(releases.Beta)
		if minorLine(betaCore) == minorLine(core) && compareSemver(cleanInstalled, releases.Beta) < 0 {
			return true, releases.Beta
		}
	}
	return false, ""
}

// minorLine returns the "major.minor" prefix of a dotted version core.
func minorLine(core string) string {
	parts := strings.SplitN(core, ".", 3)
	if len(parts) < 2 {
		return core
	}
	return parts[0] + "." + parts[1]
}
