package panel

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/config"
)

func staticRequest(r http.Handler, method, path, accept string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if accept != "" {
		req.Header.Set("Accept-Encoding", accept)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func checkGzip(t *testing.T, w *httptest.ResponseRecorder, want []byte) {
	t.Helper()
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Fatal(w.Code, w.Header())
	}
	reader, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("gzip mismatch: %v", err)
	}
}

func TestFrontendRepresentations(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0755); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("sample"), 400)
	const bundle = "/assets/main--A_bc123.js"
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("asset-manifest.json", []byte(`{"index":{"file":"assets/main--A_bc123.js","css":["assets/app.css"]}}`))
	paths := []string{"/index.html", "/sw.js", "/manifest.webmanifest", "/assets/app.css", "/assets/data.json", "/assets/app-ordinary.js", "/favicon.svg", "/assets/a.png", "/assets/font.woff2"}
	for _, p := range append(paths, bundle) {
		write(p, data)
	}
	r := gin.New()
	(&App{cfg: config.PanelConfig{WebDir: dir}}).mountFrontend(r)
	get := func(accept string, h ...string) *httptest.ResponseRecorder {
		return staticRequest(r, "GET", bundle, accept, h...)
	}
	for _, a := range []string{"gzip", "br, gzip", "GZip; Q=0.7, identity;q=0.2", "*", "*;q=0,gzip;q=1"} {
		checkGzip(t, get(a), data)
	}
	checkGzip(t, get("br", "Accept-Encoding", "gzip"), data)
	for _, a := range []string{"", "br", "identity", "gzip;q=0", "gzip;q=0,*", "identity;q=1,gzip;q=0.5", "gzip;q=1.1", "*;q=0,identity"} {
		w := get(a)
		if w.Code != 200 || w.Header().Get("Content-Encoding") != "" || !bytes.Equal(data, w.Body.Bytes()) || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatal(a, w.Code, w.Header())
		}
	}
	for _, a := range []string{"*;q=0", "identity;q=0,br", "gzip;q=0,identity;q=0"} {
		if get(a).Code != 406 {
			t.Fatal(a)
		}
	}
	gz := get("gzip")
	tag := gz.Header().Get("ETag")
	if tag == "" || tag == get("").Header().Get("ETag") || gz.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatal(gz.Header())
	}
	head := staticRequest(r, "HEAD", bundle, "gzip")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(gz.Body.Len()) || head.Header().Get("ETag") != tag {
		t.Fatal(head.Header())
	}
	w := get("gzip", "If-None-Match", tag)
	if w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "" || w.Header().Get("Vary") == "" || get("", "If-None-Match", tag).Code != 200 {
		t.Fatal(w.Code, w.Header())
	}
	w = get("gzip", "Range", "bytes=1-3")
	if w.Code != 206 || w.Body.String() != "amp" || w.Header().Get("Content-Length") != "3" || w.Header().Get("Content-Encoding") != "" {
		t.Fatal(w.Code, w.Header())
	}
	checkGzip(t, get("gzip,identity;q=0", "Range", "bytes=1-3"), data)
	if get("gzip", "Range", "bytes=99999-").Code != 416 {
		t.Fatal("invalid range")
	}
	for _, p := range append(paths, "/", "/admin/users") {
		w := staticRequest(r, "GET", p, "gzip")
		if !strings.Contains(w.Header().Get("Cache-Control"), "no-cache") {
			t.Fatal(p, w.Header())
		}
		if strings.HasSuffix(p, ".png") || strings.HasSuffix(p, ".woff2") {
			if !bytes.Equal(w.Body.Bytes(), data) || w.Header().Get("Content-Encoding") != "" {
				t.Fatal(p)
			}
		} else {
			checkGzip(t, w, data)
		}
	}
	write("sw.js", []byte("updated"))
	checkGzip(t, staticRequest(r, "GET", "/sw.js", "gzip"), []byte("updated"))
	if staticRequest(r, "GET", "/assets/../index.html", "gzip").Code != 404 {
		t.Fatal("escaped assets")
	}
}

func TestFrontendLeavesStreamsAlone(t *testing.T) {
	r := gin.New()
	r.GET("/api/servers/:id/traffic/live", func(c *gin.Context) {
		c.Header("Content-Type", "text/event-stream")
		c.Writer.WriteString("data: first\n\n")
		c.Writer.Flush()
	})
	(&App{cfg: config.PanelConfig{WebDir: t.TempDir()}}).mountFrontend(r)
	w := staticRequest(r, "GET", "/api/servers/1/traffic/live", "gzip")
	if !w.Flushed || w.Body.String() != "data: first\n\n" || w.Header().Get("Content-Encoding") != "" || w.Header().Get("Vary") != "" {
		t.Fatal(w.Header())
	}
	if staticRequest(r, "GET", "/api/missing", "gzip").Code != 404 {
		t.Fatal("api fallback")
	}
}

func TestFrontendBuiltBundles(t *testing.T) {
	dir := "../../../web/dist"
	if !fileExists(filepath.Join(dir, "asset-manifest.json")) {
		t.Skip("build web first")
	}
	r := gin.New()
	(&App{cfg: config.PanelConfig{WebDir: dir}}).mountFrontend(r)
	for _, ext := range []string{"js", "css"} {
		files, err := filepath.Glob(filepath.Join(dir, "assets", "index-*."+ext))
		if err != nil || len(files) != 1 {
			t.Fatal(files, err)
		}
		raw, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		path := "/assets/" + filepath.Base(files[0])
		plain := staticRequest(r, "GET", path, "")
		gz := staticRequest(r, "GET", path, "br, gzip")
		if !bytes.Equal(plain.Body.Bytes(), raw) || !strings.Contains(gz.Header().Get("Cache-Control"), "immutable") || gz.Body.Len() >= len(raw) {
			t.Fatal(path, gz.Header())
		}
		checkGzip(t, gz, raw)
		t.Logf("%s %d -> %d B", path, len(raw), gz.Body.Len())
	}
}
