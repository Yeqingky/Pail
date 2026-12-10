// Package webdavtest is an in-memory WebDAV server for tests: PROPFIND
// listings, GET, PUT, MKCOL, DELETE, COPY, MOVE and PROPPATCH over one map.
// It is not a complete RFC 4918 implementation; it covers what Pail uses.
package webdavtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server is an in-memory WebDAV store. The zero value is not usable; call New.
type Server struct {
	mu       sync.Mutex
	nodes    map[string]*node
	Username string
	// Password is required when Username is set.
	Password string
	// NoProps rejects PROPPATCH with 501, like a server without dead
	// properties.
	NoProps bool
	// Now is the clock for modification times; nil uses time.Now.
	Now func() time.Time
	// Base is the URL path the server is mounted under ("/dav"), so that its
	// hrefs are absolute paths of that mount. Empty for the root.
	Base string
	// Counter makes ETags differ between writes.
	counter int
}

type node struct {
	dir         bool
	data        []byte
	modified    time.Time
	etag        string
	mtime       string // pail-mtime property
	compression string // pail-compression property
	contentType string
}

// New returns an empty server with a root collection.
func New() *Server {
	return &Server{nodes: map[string]*node{"": {dir: true, modified: time.Now()}}}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func etagOf(data []byte, n int) string {
	h := sha256.Sum256(append(append([]byte("pail:"), data...), byte(n)))
	return `"` + hex.EncodeToString(h[:8]) + `"`
}

// SeedFile stores a file at key ("a/b.txt"), creating parent collections.
func (s *Server) SeedFile(key string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seedParents(key)
	s.counter++
	s.nodes[key] = &node{data: append([]byte(nil), data...), modified: s.now(), etag: etagOf(data, s.counter), contentType: "application/octet-stream"}
}

// SeedDir stores an empty collection at key ("a/b" or "a/b/").
func (s *Server) SeedDir(key string) {
	key = strings.Trim(key, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == "" {
		return
	}
	s.seedParents(key)
	if n := s.nodes[key]; n == nil || !n.dir {
		s.nodes[key] = &node{dir: true, modified: s.now()}
	}
}

func (s *Server) seedParents(key string) {
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			dir := key[:i]
			if s.nodes[dir] == nil {
				s.nodes[dir] = &node{dir: true, modified: s.now()}
			}
		}
	}
}

// Has reports whether key exists.
func (s *Server) Has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.nodes[strings.Trim(key, "/")]
	return ok
}

// FileData returns the bytes of a file and whether it exists.
func (s *Server) FileData(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[strings.Trim(key, "/")]
	if n == nil || n.dir {
		return nil, false
	}
	return append([]byte(nil), n.data...), true
}

// SetMTime stores the pail-mtime property of key.
func (s *Server) SetMTime(key string, t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.nodes[strings.Trim(key, "/")]; n != nil {
		n.mtime = t.UTC().Format(time.RFC3339Nano)
	}
}

// Child returns the ETag of key.
func (s *Server) ETag(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.nodes[strings.Trim(key, "/")]; n != nil {
		return n.etag
	}
	return ""
}

// Handler returns the HTTP handler of the server.
func (s *Server) Handler() http.Handler {
	h := http.HandlerFunc(s.serve)
	if s.Base != "" {
		return http.StripPrefix(s.Base, h)
	}
	return h
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if s.Username != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != s.Username || p != s.Password {
			w.Header().Set("WWW-Authenticate", `Basic realm="webdavtest"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	key := strings.TrimPrefix(r.URL.Path, "/")
	switch r.Method {
	case "PROPFIND":
		s.propfind(w, r, key)
	case http.MethodGet:
		s.get(w, r, key)
	case http.MethodPut:
		s.put(w, r, key)
	case "MKCOL":
		s.mkcol(w, r, key)
	case http.MethodDelete:
		s.delete(w, r, key)
	case "COPY", "MOVE":
		s.copyMove(w, r, key)
	case "PROPPATCH":
		s.proppatch(w, r, key)
	case http.MethodOptions:
		w.Header().Set("DAV", "1, 2")
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) propfind(w http.ResponseWriter, r *http.Request, key string) {
	depth := r.Header.Get("Depth")
	if depth == "" {
		http.Error(w, "depth required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key = strings.Trim(key, "/")
	n := s.nodes[key]
	if n == nil {
		http.NotFound(w, r)
		return
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<D:multistatus xmlns:D="DAV:">` + "\n")
	s.writeResponse(&b, key, n)
	if depth != "0" {
		prefix := ""
		if key != "" {
			prefix = key + "/"
		}
		keys := make([]string, 0, len(s.nodes))
		for k := range s.nodes {
			if k == key || !strings.HasPrefix(k, prefix) {
				continue
			}
			if depth == "1" && strings.Contains(strings.TrimPrefix(k, prefix), "/") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s.writeResponse(&b, k, s.nodes[k])
		}
	}
	b.WriteString(`</D:multistatus>`)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	io.WriteString(w, b.String())
}

func (s *Server) writeResponse(b *strings.Builder, key string, n *node) {
	href := s.Base + "/"
	if key != "" {
		href = s.Base + "/" + (&url.URL{Path: key}).EscapedPath()
		if n.dir {
			href += "/"
		}
	}
	b.WriteString("<D:response><D:href>" + xmlEscape(href) + "</D:href>")
	b.WriteString("<D:propstat><D:prop>")
	if n.dir {
		b.WriteString("<D:resourcetype><D:collection/></D:resourcetype>")
	} else {
		b.WriteString("<D:resourcetype/>")
		b.WriteString("<D:getcontentlength>" + strconv.Itoa(len(n.data)) + "</D:getcontentlength>")
		b.WriteString("<D:getcontenttype>" + xmlEscape(n.contentType) + "</D:getcontenttype>")
	}
	b.WriteString("<D:getlastmodified>" + n.modified.UTC().Format(http.TimeFormat) + "</D:getlastmodified>")
	if n.etag != "" {
		b.WriteString("<D:getetag>" + xmlEscape(n.etag) + "</D:getetag>")
	}
	if n.mtime != "" {
		b.WriteString(`<P:pail-mtime xmlns:P="urn:pail:ns">` + xmlEscape(n.mtime) + `</P:pail-mtime>`)
	}
	if n.compression != "" {
		b.WriteString(`<P:pail-compression xmlns:P="urn:pail:ns">` + xmlEscape(n.compression) + `</P:pail-compression>`)
	}
	b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
}

func (s *Server) get(w http.ResponseWriter, r *http.Request, key string) {
	s.mu.Lock()
	n := s.nodes[strings.Trim(key, "/")]
	if n == nil || n.dir {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	etag, data, modified := n.etag, append([]byte(nil), n.data...), n.modified
	contentType := n.contentType
	s.mu.Unlock()
	if m := r.Header.Get("If-Match"); m != "" && m != etag {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	offset := int64(0)
	if rg := r.Header.Get("Range"); strings.HasPrefix(rg, "bytes=") {
		v := strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-")
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			offset = n
		}
	}
	if offset >= int64(len(data)) && len(data) > 0 {
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Last-Modified", modified.UTC().Format(http.TimeFormat))
	if offset > 0 {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(data)-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	w.Write(data[offset:])
}

func (s *Server) put(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.TrimSuffix(strings.TrimPrefix(key, "/"), "/")
	if key == "" {
		http.Error(w, "cannot write the root", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	parent := parentOf(key)
	if p := s.nodes[parent]; p == nil || !p.dir {
		s.mu.Unlock()
		http.Error(w, "parent missing", http.StatusConflict)
		return
	}
	if m := r.Header.Get("If-Match"); m != "" {
		if n := s.nodes[key]; n == nil || n.etag != m {
			s.mu.Unlock()
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
	}
	if m := r.Header.Get("If-None-Match"); m == "*" {
		if s.nodes[key] != nil {
			s.mu.Unlock()
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
	}
	existed := s.nodes[key] != nil
	s.counter++
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	s.nodes[key] = &node{data: data, modified: s.now(), etag: etagOf(data, s.counter), contentType: ct}
	s.mu.Unlock()
	if existed {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (s *Server) mkcol(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.Trim(key, "/")
	if key == "" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nodes[key] != nil {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if p := s.nodes[parentOf(key)]; p == nil || !p.dir {
		http.Error(w, "parent missing", http.StatusConflict)
		return
	}
	s.nodes[key] = &node{dir: true, modified: s.now()}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.Trim(key, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nodes[key] == nil {
		http.NotFound(w, r)
		return
	}
	prefix := key + "/"
	for k := range s.nodes {
		if k == key || strings.HasPrefix(k, prefix) {
			delete(s.nodes, k)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) copyMove(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.Trim(key, "/")
	dest, err := url.Parse(r.Header.Get("Destination"))
	if err != nil || dest.Path == "" {
		http.Error(w, "destination required", http.StatusBadRequest)
		return
	}
	d := strings.Trim(strings.TrimPrefix(dest.Path, "/"), "/")
	overwrite := strings.EqualFold(r.Header.Get("Overwrite"), "T")
	s.mu.Lock()
	defer s.mu.Unlock()
	from := s.nodes[key]
	if from == nil {
		http.NotFound(w, r)
		return
	}
	if p := s.nodes[parentOf(d)]; p == nil || !p.dir {
		http.Error(w, "parent missing", http.StatusConflict)
		return
	}
	if s.nodes[d] != nil && !overwrite {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	existed := s.nodes[d] != nil
	if existed {
		prefix := d + "/"
		for k := range s.nodes {
			if k == d || strings.HasPrefix(k, prefix) {
				delete(s.nodes, k)
			}
		}
	}
	s.counter++
	n := *from
	if n.dir {
		s.nodes[d] = &node{dir: true, modified: s.now()}
		prefix := key + "/"
		for k, child := range s.nodes {
			if strings.HasPrefix(k, prefix) {
				s.nodes[d+"/"+strings.TrimPrefix(k, prefix)] = child
			}
		}
	} else {
		n.etag = etagOf(n.data, s.counter)
		n.modified = s.now()
		s.nodes[d] = &n
	}
	if r.Method == "MOVE" {
		delete(s.nodes, key)
		prefix := key + "/"
		for k := range s.nodes {
			if strings.HasPrefix(k, prefix) {
				delete(s.nodes, k)
			}
		}
	}
	if existed {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (s *Server) proppatch(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.Trim(key, "/")
	if s.NoProps {
		http.Error(w, "not implemented", http.StatusNotImplemented)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var update struct {
		Set struct {
			Prop struct {
				MTime       string `xml:"pail-mtime"`
				Compression string `xml:"pail-compression"`
			} `xml:"prop"`
		} `xml:"set"`
	}
	if err := xml.Unmarshal(body, &update); err != nil {
		http.Error(w, "invalid xml", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	n := s.nodes[key]
	if n != nil {
		if update.Set.Prop.MTime != "" {
			n.mtime = update.Set.Prop.MTime
		}
		if update.Set.Prop.Compression != "" {
			n.compression = update.Set.Prop.Compression
		}
	}
	s.mu.Unlock()
	if n == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	href := s.Base + "/"
	if key != "" {
		href = s.Base + "/" + (&url.URL{Path: key}).EscapedPath()
	}
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>%s</D:href><D:propstat><D:prop><P:pail-mtime xmlns:P="urn:pail:ns">%s</P:pail-mtime></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`,
		xmlEscape(href), xmlEscape(update.Set.Prop.MTime))
}

func parentOf(key string) string {
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		return key[:i]
	}
	return ""
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
