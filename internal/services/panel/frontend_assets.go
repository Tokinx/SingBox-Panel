package panel

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

type frontendAssets struct {
	dir         string
	immutable   map[string]bool
	mu          sync.Mutex
	compressed  map[[32]byte][]byte
	cachedBytes int
}

var bundleName = regexp.MustCompile(`^assets/[^/]+-[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+$`)

// Public files can look like chunks. Trust only Vite output, and revalidate
// everything for older installations without a build manifest.
func newFrontendAssets(dir string) *frontendAssets {
	a := &frontendAssets{dir: dir, immutable: map[string]bool{}, compressed: map[[32]byte][]byte{}}
	var manifest map[string]struct {
		File        string
		CSS, Assets []string
	}
	data, err := os.ReadFile(filepath.Join(dir, "asset-manifest.json"))
	if err == nil && json.Unmarshal(data, &manifest) == nil {
		for _, chunk := range manifest {
			for _, name := range append(append(chunk.CSS, chunk.Assets...), chunk.File) {
				if bundleName.MatchString(name) {
					a.immutable[name] = true
				}
			}
		}
	}
	return a
}

var qualityValue = regexp.MustCompile(`^(0(\.[0-9]{0,3})?|1(\.0{0,3})?)$`)

// An implicit identity is a fallback. Explicit coding weights override '*'.
func frontendEncoding(values []string, compressible bool) (gzipOK, identityOK bool) {
	weights := map[string]float64{}
	for _, part := range strings.Split(strings.ToLower(strings.Join(values, ",")), ",") {
		coding, param, hasParam := strings.Cut(part, ";")
		q := 1.0
		if hasParam {
			key, value, _ := strings.Cut(param, "=")
			value = strings.TrimSpace(value)
			if strings.TrimSpace(key) != "q" || !qualityValue.MatchString(value) {
				q = 0
			} else {
				q, _ = strconv.ParseFloat(value, 64)
			}
		}
		weights[strings.TrimSpace(coding)] = q
	}
	wildcard, star := weights["*"]
	g, explicit := weights["gzip"]
	if !explicit {
		g = wildcard
	}
	id, explicitID := weights["identity"]
	return compressible && g > 0 && g >= id, id > 0 || (!explicitID && (!star || wildcard > 0))
}

func (a *frontendAssets) gzipBytes(key [32]byte, data []byte) []byte {
	a.mu.Lock()
	cached := a.compressed[key]
	a.mu.Unlock()
	if cached != nil {
		return cached
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	// bytes.Buffer writes cannot fail.
	_, _ = w.Write(data)
	_ = w.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.compressed[key] == nil && len(a.compressed) < 256 && a.cachedBytes+buf.Cap() <= 8<<20 {
		a.compressed[key] = buf.Bytes()
		a.cachedBytes += buf.Cap()
	}
	return buf.Bytes()
}

func (a *frontendAssets) serve(c *gin.Context, name string) {
	if !fs.ValidPath(name) || strings.Contains(name, "\\") {
		c.Status(http.StatusNotFound)
		return
	}
	f, err := os.OpenInRoot(a.dir, filepath.FromSlash(name))
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		c.Status(http.StatusNotFound)
		return
	}
	ext := strings.ToLower(filepath.Ext(name))
	compressible := false
	switch ext {
	case ".js", ".mjs", ".css", ".html", ".svg", ".json", ".webmanifest", ".txt", ".xml", ".map":
		compressible = info.Size() <= 8<<20
	}
	req := c.Request
	c.Writer.Header().Add("Vary", "Accept-Encoding")
	encoded, plain := frontendEncoding(req.Header.Values("Accept-Encoding"), compressible)
	if !encoded && !plain {
		c.Status(http.StatusNotAcceptable)
		return
	}
	if a.immutable[name] {
		c.Header("Cache-Control", "public, max-age=31536000, immutable")
	} else if name != "index.html" {
		c.Header("Cache-Control", "no-cache")
	}
	if info.Size() > 8<<20 {
		http.ServeContent(c.Writer, req, name, info.ModTime(), f)
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		c.Header("Cache-Control", "no-cache")
		c.Status(http.StatusInternalServerError)
		return
	}
	// Serve byte ranges on the original file. If identity was forbidden,
	// ignore the optional Range and send the complete encoded representation.
	if req.Header.Get("Range") != "" && plain {
		encoded = false
	}
	digest := sha256.Sum256(data)
	if encoded {
		if req.Header.Get("Range") != "" {
			req = req.Clone(req.Context())
			req.Header.Del("Range")
		}
		data = a.gzipBytes(digest, data)
		digest = sha256.Sum256(data)
		c.Header("Content-Encoding", "gzip")
		c.Header("Content-Length", strconv.Itoa(len(data)))
		typ := mime.TypeByExtension(ext)
		if typ == "" {
			typ = "application/octet-stream"
		}
		c.Header("Content-Type", typ)
	}
	c.Header("ETag", fmt.Sprintf(`"%x"`, digest))
	http.ServeContent(c.Writer, req, name, info.ModTime(), bytes.NewReader(data))
}
