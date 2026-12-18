package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func init() {
	// Unrelated handler tests must never fetch real releases.
	sbReleases.url = ""
}

func mockReleases(t *testing.T, handler http.HandlerFunc) *singboxReleaseCache {
	t.Helper()
	server := httptest.NewServer(handler)
	previous := sbReleases
	cache := &singboxReleaseCache{url: server.URL, client: server.Client()}
	cache.client.Timeout = 5 * time.Second
	sbReleases = cache
	t.Cleanup(func() {
		sbReleases = previous
		server.Close()
	})
	return cache
}

func waitForRefresh(t *testing.T, cache *singboxReleaseCache) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		cache.mu.Lock()
		busy := cache.refreshing
		cache.mu.Unlock()
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("refresh did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCompareSemver(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		// equal
		{"1.14.0", "1.14.0", 0},
		{"1.14.0-rc.1", "1.14.0-rc.1", 0},
		// a < b
		{"1.13.0", "1.14.0", -1},
		{"1.14.0", "1.14.1", -1},
		{"1.9.0", "1.10.0", -1},
		{"1.14.0-rc.1", "1.14.0", -1}, // pre-release < release
		// a > b
		{"1.15.0", "1.14.0", 1},
		{"1.14.1", "1.14.0", 1},
		{"1.10.0", "1.9.0", 1},
		{"1.14.0", "1.14.0-rc.1", 1}, // release > pre-release
		// pre-release stages and numeric identifiers
		{"1.15.0-alpha.10", "1.15.0-beta.1", -1}, // alpha < beta regardless of number
		{"1.15.0-beta.1", "1.15.0-alpha.10", 1},
		{"1.14.0-beta.16", "1.14.0-rc.1", -1},
		{"1.15.0-alpha.9", "1.15.0-alpha.10", -1}, // numeric, not lexical
		{"1.15.0-alpha.10", "1.15.0-alpha.9", 1},
		{"1.15.0-alpha", "1.15.0-alpha.1", -1},
	}
	for _, tt := range tests {
		got := compareSemver(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestCheckSingboxUpdate_InstalledIsNewer(t *testing.T) {
	// When installed version is newer than cached latest,
	// should NOT report an update.
	releases := SingboxLatestReleases{Stable: "1.14.0", Beta: "1.15.0-rc.1"}

	// Installed 1.15.0 > cached stable 1.14.0 → no update
	hasUp, latest := checkSingboxUpdate("1.15.0", releases)
	if hasUp {
		t.Errorf("1.15.0 vs stable=1.14.0: hasUpdate=%v, latest=%q — should be false", hasUp, latest)
	}

	// Installed 1.14.0 == cached stable 1.14.0 → no update
	hasUp, latest = checkSingboxUpdate("1.14.0", releases)
	if hasUp {
		t.Errorf("1.14.0 vs stable=1.14.0: hasUpdate=%v, latest=%q — should be false", hasUp, latest)
	}

	// Installed 1.13.0 < cached stable 1.14.0 → has update
	hasUp, latest = checkSingboxUpdate("1.13.0", releases)
	if !hasUp {
		t.Errorf("1.13.0 vs stable=1.14.0: hasUpdate=%v — should be true", hasUp)
	}
	if latest != "1.14.0" {
		t.Errorf("latest should be 1.14.0, got %q", latest)
	}
}

func TestCheckSingboxUpdate_BetaIsNewer(t *testing.T) {
	releases := SingboxLatestReleases{Stable: "1.14.0", Beta: "1.15.0-beta.1"}

	// Installed beta 1.15.0-beta.1 == cached beta 1.15.0-beta.1 → no update
	hasUp, _ := checkSingboxUpdate("1.15.0-beta.1", releases)
	if hasUp {
		t.Error("same beta version should not report update")
	}

	// Installed beta 1.15.0-beta.2 > cached beta 1.15.0-beta.1 → no update
	hasUp, _ = checkSingboxUpdate("1.15.0-beta.2", releases)
	if hasUp {
		t.Error("newer beta version should not report update")
	}
}

func TestCheckSingboxUpdate_StaysOnSafeLine(t *testing.T) {
	releases := SingboxLatestReleases{Stable: "1.14.2", Beta: "1.15.0-alpha.10"}
	tests := []struct {
		installed  string
		wantUpdate bool
		wantLatest string
	}{
		{"1.14.2", false, ""},              // stable never offered an alpha
		{"1.14.0", true, "1.14.2"},         // newer stable
		{"1.14.0-beta.17", true, "1.14.2"}, // pre-release → its stable release
		{"1.14.0-rc.5", true, "1.14.2"},
		{"1.15.0-alpha.3", true, "1.15.0-alpha.10"}, // same minor line pre-release
		{"1.15.0-alpha.10", false, ""},
		{"v1.15.0-alpha.9", true, "1.15.0-alpha.10"}, // tolerate a v prefix
	}
	for _, tt := range tests {
		hasUp, latest := checkSingboxUpdate(tt.installed, releases)
		if hasUp != tt.wantUpdate || latest != tt.wantLatest {
			t.Errorf("checkSingboxUpdate(%q) = %v, %q; want %v, %q", tt.installed, hasUp, latest, tt.wantUpdate, tt.wantLatest)
		}
	}
	// A pre-release of the current line is not pushed to the next minor's alpha.
	if hasUp, latest := checkSingboxUpdate("1.14.0-beta.3", SingboxLatestReleases{Beta: "1.15.0-alpha.10"}); hasUp {
		t.Errorf("1.14 beta was offered next-minor alpha %q", latest)
	}
}

func TestSingboxReleaseBackoff(t *testing.T) {
	const valid = `[{"tag_name":"v1.15.0-alpha.4","prerelease":true},{"tag_name":"v1.14.1"}]`
	responses := []struct {
		status int
		body   string
	}{
		{429, ""}, {503, ""}, {200, "{"}, {200, valid + "junk"}, {200, "[]"},
		{200, `[{"tag_name":"v9.0.bad"}]`},
		{200, `[{"tag_name":"v9.0.0-alpha.1"}]`},
		{200, `[{"tag_name":"v99999999999999999999999.0.0"}]`},
		{200, valid + strings.Repeat(" ", (4<<20)+1-len(valid))},
		{200, valid},
	}
	var calls atomic.Int32
	cache := mockReleases(t, func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		if n == 1 {
			<-r.Context().Done()
			return
		}
		if n > len(responses)+1 {
			t.Error("extra request")
			return
		}
		response := responses[n-2]
		w.WriteHeader(response.status)
		_, _ = w.Write([]byte(response.body))
	})
	old := SingboxLatestReleases{Stable: "1.14.0", Beta: "1.15.0-alpha.3"}
	cache.latest = old
	cache.client.Timeout = 250 * time.Millisecond
	for i := 0; i <= len(responses); i++ {
		cache.next = time.Time{} // advance to the next retry window
		start := time.Now()
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() { getLatestSingboxReleases() })
		}
		wg.Wait()
		waitForRefresh(t, cache)
		if i == 0 {
			cache.client.Timeout = 5 * time.Second
		}
		if i < len(responses) {
			delay := min(15*time.Minute, time.Minute<<i)
			if cache.latest != old || cache.backoff != delay || cache.next.Before(start.Add(delay)) || cache.next.After(time.Now().Add(delay)) {
				t.Fatalf("attempt %d: got %+v, backoff %v, next %v", i, cache.latest, cache.backoff, cache.next)
			}
			invalidateSingboxReleaseCache()
		} else {
			if cache.latest != (SingboxLatestReleases{Stable: "1.14.1", Beta: "1.15.0-alpha.4"}) || cache.backoff != 0 || cache.next.Before(start.Add(time.Hour)) {
				t.Fatalf("failed recovery: %+v", cache.latest)
			}
			if update, version := checkSingboxUpdate("1.14.0", cache.latest); !update || version != "1.14.1" {
				t.Fatal("missing update after recovery")
			}
		}
		for range 32 {
			getLatestSingboxReleases()
		}
		waitForRefresh(t, cache)
		if got := int(calls.Load()); got != i+1 {
			t.Fatalf("window %d: %d requests", i, got)
		}
	}
}

func TestSingboxReleaseMixedTags(t *testing.T) {
	cache := mockReleases(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[
			{"tag_name":"nightly"},
			{"tag_name":"v9.0.0-alpha.1"},
			{"tag_name":"v1.14.2"},
			{"tag_name":"v9.0.0","prerelease":true},
			{"tag_name":"v1.15.0-beta.2","prerelease":true}
		]`))
	})
	want := SingboxLatestReleases{Stable: "1.14.2", Beta: "1.15.0-beta.2"}
	if got := cache.fetch(); got != want {
		t.Fatalf("mixed releases = %+v, want %+v", got, want)
	}
}

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSingboxReleaseInvalidatedFailure(t *testing.T) {
	for _, failure := range []string{"503", "panic"} {
		t.Run(failure, func(t *testing.T) {
			cache := mockReleases(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`[{"tag_name":"v1.14.2"}]`))
			})
			transport := cache.client.Transport
			started, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var calls atomic.Int32
			cache.client.Transport = releaseTransport(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) != 1 {
					return transport.RoundTrip(req)
				}
				close(started)
				<-release
				if failure == "panic" {
					panic("mock transport panic")
				}
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			})
			cache.latest.Stable = "1.14.1"
			getLatestSingboxReleases()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("refresh did not start")
			}
			invalidateSingboxReleaseCache()
			unblock()
			waitForRefresh(t, cache)
			if calls.Load() != 1 || cache.backoff != time.Minute || cache.latest.Stable != "1.14.1" || cache.generation != 1 {
				t.Fatalf("after failure: calls=%d delay=%v latest=%+v generation=%d", calls.Load(), cache.backoff, cache.latest, cache.generation)
			}
			next := cache.next
			invalidateSingboxReleaseCache()
			waitForRefresh(t, cache)
			if calls.Load() != 1 || cache.generation != 1 || cache.next != next {
				t.Fatal("invalidation bypassed backoff or changed generation")
			}
			cache.next = time.Time{}
			getLatestSingboxReleases()
			waitForRefresh(t, cache)
			if calls.Load() != 2 || cache.latest.Stable != "1.14.2" || cache.backoff != 0 {
				t.Fatalf("recovery: calls=%d latest=%+v delay=%v", calls.Load(), cache.latest, cache.backoff)
			}
		})
	}
}

func releaseTestRouter(t *testing.T) (*gin.Engine, *Hub) {
	db := testDB(t)
	srv := model.Server{Name: "test", AgentToken: "local", SingboxInstalled: true, SingboxVersion: "1.14.0"}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	hub := NewHub(db)
	a := &App{db: db, hub: hub, orch: NewOrchestrator(db, hub), serverOperations: newKeyedMutex[uint]()}
	router := gin.New()
	router.GET("/servers", a.listServers)
	router.GET("/servers/:id", a.getServer)
	router.POST("/install/:id", a.installSingbox)
	router.GET("/status/:id", a.serverStatus)
	return router, hub
}

func TestSingboxReleaseNonblockingHandlers(t *testing.T) {
	router, _ := releaseTestRouter(t)
	for _, stable := range []string{"", "1.14.1"} {
		t.Run("cached="+stable, func(t *testing.T) {
			gate := make(chan struct{})
			var calls atomic.Int32
			cache := mockReleases(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				<-gate
				_, _ = w.Write([]byte(`[{"tag_name":"v1.14.2"}]`))
			})
			cache.latest.Stable = stable
			release := sync.OnceFunc(func() { close(gate) })
			defer release()
			done := make(chan *httptest.ResponseRecorder, 8)
			for i := range 8 {
				go func() {
					w := httptest.NewRecorder()
					router.ServeHTTP(w, httptest.NewRequest("GET", []string{"/servers", "/servers/1"}[i%2], nil))
					done <- w
				}()
			}
			deadline := time.After(2 * time.Second)
			for range 8 {
				select {
				case w := <-done:
					body := w.Body.String()
					if w.Code != 200 || strings.Contains(body, `"singbox_has_update":true`) != (stable != "") || strings.Contains(body, `"singbox_latest_version"`) != (stable != "") || !strings.Contains(body, stable) {
						t.Fatalf("unexpected response %s", body)
					}
				case <-deadline:
					t.Fatal("handler waited for upstream")
				}
			}
			release()
			waitForRefresh(t, cache)
			if calls.Load() != 1 || cache.latest.Stable != "1.14.2" {
				t.Fatalf("requests=%d releases=%+v", calls.Load(), cache.latest)
			}
		})
	}
}

func TestSingboxReleaseUpgradeDuringRefresh(t *testing.T) {
	router, hub := releaseTestRouter(t)
	var calls, active atomic.Int32
	started := make(chan int32, 4)
	gate := make(chan struct{})
	cache := mockReleases(t, func(w http.ResponseWriter, _ *http.Request) {
		if active.Add(1) != 1 {
			t.Error("overlapping fetches")
		}
		defer active.Add(-1)
		n := calls.Add(1)
		started <- n
		<-gate
		if n == 1 {
			_, _ = w.Write([]byte(`[{"tag_name":"v9.0.0"}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"tag_name":"v1.14.2"}]`))
	})
	defer close(gate)
	waitStart := func(want int32) {
		t.Helper()
		select {
		case n := <-started:
			if n != want {
				t.Fatalf("request %d, want %d", n, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no background refresh")
		}
	}
	cache.latest.Stable = "1.14.1"
	cache.next = time.Now().Add(time.Hour)
	connectedTestAgentWithData(hub, 1, protocol.CmdGetStatus, []byte(`{"singbox_installed":true,"singbox_version":"1.14.0"}`), t)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/status/1", nil))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	waitStart(1)
	connectedTestAgent(hub, 1, protocol.CmdInstallSingbox, t)
	w = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/install/1", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	cache.mu.Lock()
	generation := cache.generation
	cache.mu.Unlock()
	if generation != 2 {
		t.Fatal("upgrade did not invalidate in-flight response")
	}
	for range 10 {
		invalidateSingboxReleaseCache()
	}
	gate <- struct{}{}
	waitStart(2)
	if got := getLatestSingboxReleases(); got.Stable != "1.14.1" {
		t.Fatalf("obsolete result published: %+v", got)
	}
	gate <- struct{}{}
	waitForRefresh(t, cache)
	if calls.Load() != 2 || cache.latest.Stable != "1.14.2" {
		t.Fatalf("requests=%d releases=%+v", calls.Load(), cache.latest)
	}
}
