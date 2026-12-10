// Package webdav is the WebDAV protocol layer of Pail: listings by PROPFIND,
// transfers by GET and PUT, and the file operations DELETE, MKCOL, COPY and
// MOVE over one HTTP endpoint. The endpoint's path is the root of the storage
// the account sees; keys are slash-separated paths below it.
package webdav

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// maxResponse bounds a PROPFIND response, about 32 MiB; a larger multistatus
// is refused instead of read into memory.
const maxResponse = 32 << 20

// maxErrorBody bounds the part of a failed response quoted in an error.
const maxErrorBody = 512

// maxWalkDepth bounds a recursive listing, so that a server that links a
// collection into itself cannot loop forever.
const maxWalkDepth = 64

// DirectConnection as Config.ProxyURL connects without any proxy, ignoring
// HTTP_PROXY, HTTPS_PROXY and NO_PROXY too.
const DirectConnection = "direct"

// Config describes one WebDAV endpoint. Username and Password empty send no
// Authorization header (anonymous access).
type Config struct {
	Endpoint           string
	Username           string
	Password           string
	ProxyURL           string // "" follows the environment; see DirectConnection
	InsecureSkipVerify bool
	HTTP1Only          bool
	// HTTPClient overrides the built client (tests).
	HTTPClient *http.Client
}

// Client talks to one WebDAV endpoint. It is safe for concurrent use.
type Client struct {
	endpoint *url.URL
	base     string // decoded path of the root, no trailing slash
	http     *http.Client
	username string
	password string
}

// New builds a client. The endpoint must be an http(s) URL without user
// information, query or fragment; its path is the root of the storage.
func New(cfg Config) (*Client, error) {
	raw := strings.TrimSpace(cfg.Endpoint)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the WebDAV endpoint must be an http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the WebDAV endpoint takes no user name, query or fragment")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tr, err := newTransport(cfg)
		if err != nil {
			return nil, err
		}
		hc = &http.Client{Transport: tr, CheckRedirect: sameMethodRedirect}
	}
	ep := *u
	ep.Path = strings.TrimRight(ep.Path, "/")
	ep.RawPath = ""
	ep.RawQuery, ep.Fragment = "", ""
	return &Client{endpoint: &ep, base: ep.Path, http: hc, username: cfg.Username, password: cfg.Password}, nil
}

func newTransport(cfg Config) (*http.Transport, error) {
	proxy := http.ProxyFromEnvironment
	switch strings.TrimSpace(cfg.ProxyURL) {
	case "":
	case DirectConnection:
		proxy = nil
	default:
		u, err := url.Parse(cfg.ProxyURL)
		if err != nil || u.Host == "" {
			return nil, errors.New("the proxy must look like socks5://127.0.0.1:1080 or http://127.0.0.1:8080")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("proxy scheme %q is not supported; use http, https or socks5", u.Scheme)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		// Like the S3 client: a fixed proxy still lets local addresses and the
		// hosts in NO_PROXY connect directly.
		hp := httpproxy.FromEnvironment()
		hp.HTTPProxy, hp.HTTPSProxy = u.String(), u.String()
		pick := hp.ProxyFunc()
		proxy = func(r *http.Request) (*url.URL, error) { return pick(r.URL) }
	}
	tr := &http.Transport{
		Proxy:                 proxy,
		ForceAttemptHTTP2:     !cfg.HTTP1Only,
		DisableCompression:    true, // object bytes must never be decompressed by the transport
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
	}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify}
	return tr, nil
}

// sameMethodRedirect lets GET and HEAD follow redirects, but keeps a
// PROPFIND, PUT, DELETE, MKCOL, COPY or MOVE from being turned into a GET by
// a 301 or 302: the redirect is returned as an error instead.
func sameMethodRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 {
		switch via[len(via)-1].Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return nil
		}
	}
	return http.ErrUseLastResponse
}

// Entry is one collection or file of a listing. Path is relative to the
// endpoint's root, uses "/" between segments and ends with "/" for a
// collection; the root itself is "".
type Entry struct {
	Path       string
	Name       string
	Collection bool
	Size       int64
	// SizeKnown is false when the multistatus did not report
	// getcontentlength (some servers omit it for files).
	SizeKnown   bool
	Modified    time.Time
	ETag        string
	ContentType string
	// MTime is the pail-mtime dead property, RFC 3339; "" when the server has
	// none.
	MTime string
	// Compression is the pail-compression dead property ("gzip", "zip",
	// "aes-zip"); "" when the server has none.
	Compression string
}

// StatusError is a response with an unexpected status. Body holds a short
// excerpt of the response.
type StatusError struct {
	Method string
	URL    string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	text := http.StatusText(e.Status)
	if text == "" {
		text = fmt.Sprintf("status %d", e.Status)
	}
	msg := e.Method + " " + e.URL + ": " + text
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// IsNotFound reports whether err is a 404 or 410 response.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Status == http.StatusNotFound || se.Status == http.StatusGone)
}

// IsExists reports whether err is a 405 from MKCOL, which RFC 4918 uses for an
// existing collection.
func IsExists(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusMethodNotAllowed
}

// IsConflict reports whether err is a 409 or 412 response: the target exists
// under the request's condition, or a parent collection is missing.
func IsConflict(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Status == http.StatusConflict ||
		se.Status == http.StatusPreconditionFailed)
}

// Status returns the HTTP status of err and whether err carries one.
func Status(err error) (int, bool) {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status, true
	}
	return 0, false
}

// cleanPath checks a key and returns it without a leading slash. A trailing
// "/" (a collection) is kept.
func cleanPath(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errors.New("the path contains a NUL byte")
	}
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "", nil
	}
	trailing := strings.HasSuffix(p, "/")
	body := strings.TrimSuffix(p, "/")
	for _, seg := range strings.Split(body, "/") {
		switch seg {
		case "":
			return "", errors.New("the path contains an empty segment")
		case ".", "..":
			return "", errors.New("the path contains a relative segment")
		}
	}
	if trailing {
		return body + "/", nil
	}
	return body, nil
}

// ref builds the URL of p below the root.
func (c *Client) ref(p string) *url.URL {
	u := *c.endpoint
	path := c.base
	if p != "" {
		path += "/" + p
	}
	if path == "" {
		path = "/"
	}
	u.Path = path
	u.RawPath = ""
	u.RawQuery, u.Fragment = "", ""
	return &u
}

// URLFor returns the absolute URL of key below endpoint, for public links.
// It is URL returns for a client; an invalid endpoint or key gives "".
func URLFor(endpoint, key string) string {
	c, err := New(Config{Endpoint: endpoint, HTTPClient: http.DefaultClient})
	if err != nil {
		return ""
	}
	return c.URL(key)
}

// URL returns the absolute URL of key, for public links.
func (c *Client) URL(key string) string {
	p, err := cleanPath(key)
	if err != nil {
		return ""
	}
	return c.ref(p).String()
}

// do sends one request and returns its response; the caller closes the body.
func (c *Client) do(ctx context.Context, method, p string, body io.Reader, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.ref(p).String(), body)
	if err != nil {
		return nil, err
	}
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	req.Header.Set("User-Agent", "Pail")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	return c.http.Do(req)
}

// statusError reads a short excerpt of resp and turns it into a StatusError.
func statusError(method string, req *http.Request, resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	resp.Body.Close()
	return &StatusError{Method: method, URL: req.URL.String(), Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
}

// ---- PROPFIND ----------------------------------------------------------------------------

const propfindBody = `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:P="urn:pail:ns">
  <D:prop>
    <D:resourcetype/>
    <D:getcontentlength/>
    <D:getlastmodified/>
    <D:getetag/>
    <D:getcontenttype/>
    <P:pail-mtime/>
    <P:pail-compression/>
  </D:prop>
</D:propfind>`

type multiStatus struct {
	Responses []davResponse `xml:"response"`
}

type davResponse struct {
	Href     string        `xml:"href"`
	Propstat []davPropstat `xml:"propstat"`
}

type davPropstat struct {
	Status string  `xml:"status"`
	Prop   davProp `xml:"prop"`
}

type davProp struct {
	ResourceType davResourceType `xml:"resourcetype"`
	Length       string          `xml:"getcontentlength"`
	Modified     string          `xml:"getlastmodified"`
	ETag         string          `xml:"getetag"`
	ContentType  string          `xml:"getcontenttype"`
	MTime        string          `xml:"pail-mtime"`
	Compression  string          `xml:"pail-compression"`
}

type davResourceType struct {
	Collection *struct{} `xml:"collection"`
}

// propfind asks for the properties of p at the given Depth.
func (c *Client) propfind(ctx context.Context, p, depth string) ([]davResponse, error) {
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", c.ref(p).String(), strings.NewReader(propfindBody))
	if err != nil {
		return nil, err
	}
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	req.Header.Set("User-Agent", "Pail")
	req.Header.Set("Depth", depth)
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusMultiStatus, http.StatusOK:
	default:
		return nil, statusError("PROPFIND", req, resp)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxResponse {
		return nil, errors.New("the PROPFIND response is larger than 32 MiB")
	}
	var ms multiStatus
	if err := xml.Unmarshal(b, &ms); err != nil {
		return nil, fmt.Errorf("the server sent an invalid WebDAV multistatus response: %w", err)
	}
	return ms.Responses, nil
}

// entryFromResponse turns one response into an Entry; nil when the response is
// about p itself.
func (c *Client) entryFromResponse(r davResponse, base *url.URL, p string) (*Entry, error) {
	href, err := url.Parse(strings.TrimSpace(r.Href))
	if err != nil || r.Href == "" {
		return nil, nil
	}
	u := base.ResolveReference(href)
	path := u.Path
	if c.base != "" && path != c.base && !strings.HasPrefix(path, c.base+"/") {
		return nil, fmt.Errorf("the server named %q outside the endpoint %q", path, c.base)
	}
	rel := strings.TrimPrefix(path, c.base)
	rel = strings.TrimPrefix(rel, "/")
	prop := davProp{}
	for _, ps := range r.Propstat {
		if strings.Contains(ps.Status, " 2") || ps.Status == "" {
			if ps.Prop.ResourceType.Collection != nil {
				prop.ResourceType = ps.Prop.ResourceType
			}
			if ps.Prop.Length != "" {
				prop.Length = ps.Prop.Length
			}
			if ps.Prop.Modified != "" {
				prop.Modified = ps.Prop.Modified
			}
			if ps.Prop.ETag != "" {
				prop.ETag = ps.Prop.ETag
			}
			if ps.Prop.ContentType != "" {
				prop.ContentType = ps.Prop.ContentType
			}
			if ps.Prop.MTime != "" {
				prop.MTime = ps.Prop.MTime
			}
			if ps.Prop.Compression != "" {
				prop.Compression = ps.Prop.Compression
			}
		}
	}
	dir := prop.ResourceType.Collection != nil || strings.HasSuffix(rel, "/")
	if dir && rel != "" {
		rel = strings.TrimSuffix(rel, "/") + "/"
	}
	if rel == p || rel == strings.TrimSuffix(p, "/") {
		return nil, nil
	}
	key := strings.TrimSuffix(rel, "/")
	if key == "" {
		return nil, nil
	}
	e := &Entry{Path: rel, Name: nameOf(key), Collection: dir, ETag: prop.ETag, ContentType: prop.ContentType, MTime: prop.MTime, Compression: prop.Compression}
	if n, err := strconv.ParseInt(prop.Length, 10, 64); err == nil && n >= 0 {
		e.Size, e.SizeKnown = n, true
	}
	e.Modified = parseTime(prop.Modified)
	return e, nil
}

func nameOf(key string) string {
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		return key[i+1:]
	}
	return key
}

func parseTime(s string) time.Time {
	if s = strings.TrimSpace(s); s == "" {
		return time.Time{}
	}
	for _, layout := range []string{http.TimeFormat, time.RFC3339, time.RFC1123Z, time.RFC1123, "Mon, 02 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// List returns the immediate children of path (PROPFIND Depth 1), sorted by
// path.
func (c *Client) List(ctx context.Context, path string) ([]Entry, error) {
	p, err := cleanPath(path)
	if err != nil {
		return nil, err
	}
	reqURL := c.ref(p)
	resp, err := c.propfind(ctx, p, "1")
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(resp))
	for _, r := range resp {
		e, err := c.entryFromResponse(r, reqURL, p)
		if err != nil {
			return nil, err
		}
		if e == nil {
			continue
		}
		// Depth 1 names the children, not their own descendants.
		if parentOf(e.Path) != p {
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func parentOf(p string) string {
	trimmed := strings.TrimSuffix(p, "/")
	if i := strings.LastIndexByte(trimmed, '/'); i >= 0 {
		return trimmed[:i+1]
	}
	return ""
}

// Stat returns the properties of path (PROPFIND Depth 0).
func (c *Client) Stat(ctx context.Context, path string) (Entry, error) {
	p, err := cleanPath(path)
	if err != nil {
		return Entry{}, err
	}
	reqURL := c.ref(p)
	resp, err := c.propfind(ctx, p, "0")
	if err != nil {
		return Entry{}, err
	}
	if len(resp) == 0 {
		return Entry{}, &StatusError{Method: "PROPFIND", URL: reqURL.String(), Status: http.StatusNotFound}
	}
	e, err := c.entryFromResponse(resp[0], reqURL, p)
	if err != nil {
		return Entry{}, err
	}
	if e != nil {
		return *e, nil
	}
	// The response is about p itself: take its properties.
	prop := propOf(resp[0])
	dir := prop.ResourceType.Collection != nil || strings.HasSuffix(p, "/")
	out := Entry{Path: p, Name: nameOf(strings.TrimSuffix(p, "/")), Collection: dir,
		ETag: prop.ETag, ContentType: prop.ContentType, MTime: prop.MTime,
		Compression: prop.Compression, Modified: parseTime(prop.Modified)}
	if n, err := strconv.ParseInt(prop.Length, 10, 64); err == nil && n >= 0 {
		out.Size, out.SizeKnown = n, true
	}
	return out, nil
}

func propOf(r davResponse) davProp {
	prop := davProp{}
	for _, ps := range r.Propstat {
		if strings.Contains(ps.Status, " 2") || ps.Status == "" {
			if ps.Prop.ResourceType.Collection != nil {
				prop.ResourceType = ps.Prop.ResourceType
			}
			if ps.Prop.Length != "" {
				prop.Length = ps.Prop.Length
			}
			if ps.Prop.Modified != "" {
				prop.Modified = ps.Prop.Modified
			}
			if ps.Prop.ETag != "" {
				prop.ETag = ps.Prop.ETag
			}
			if ps.Prop.ContentType != "" {
				prop.ContentType = ps.Prop.ContentType
			}
			if ps.Prop.MTime != "" {
				prop.MTime = ps.Prop.MTime
			}
			if ps.Prop.Compression != "" {
				prop.Compression = ps.Prop.Compression
			}
		}
	}
	return prop
}

// Walk calls fn for every entry below path, collections first (pre-order),
// each directory once. Entries are visited in path order within a directory.
func (c *Client) Walk(ctx context.Context, path string, fn func(Entry) error) error {
	return c.walk(ctx, path, 0, fn)
}

func (c *Client) walk(ctx context.Context, path string, depth int, fn func(Entry) error) error {
	if depth > maxWalkDepth {
		return errors.New("the WebDAV tree is deeper than 64 collections")
	}
	es, err := c.List(ctx, path)
	if err != nil {
		return err
	}
	for _, e := range es {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
		if e.Collection {
			if err := c.walk(ctx, e.Path, depth+1, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- file transfer -----------------------------------------------------------------------

// Get starts a GET of path. offset > 0 asks for the rest from that byte; a
// non-empty ifMatch sends If-Match. The caller closes the body.
func (c *Client) Get(ctx context.Context, path, ifMatch string, offset int64) (*http.Response, error) {
	p, err := cleanPath(path)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Accept-Encoding": "identity"}
	if m := strongETag(ifMatch); m != "" {
		h["If-Match"] = m
	}
	if offset > 0 {
		h["Range"] = "bytes=" + strconv.FormatInt(offset, 10) + "-"
	}
	resp, err := c.do(ctx, http.MethodGet, p, nil, h)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusPartialContent:
		return resp, nil
	default:
		return nil, statusError("GET", resp.Request, resp)
	}
}

// Headers are the standard entity headers a PUT carries.
type Headers struct {
	ContentType        string
	ContentEncoding    string
	ContentDisposition string
	ContentLanguage    string
	CacheControl       string
	Expires            string // an HTTP date
}

// Put writes body to path. size is the exact length (-1 unknown, sent chunked).
// ifNoneMatch/ifMatch are sent as conditions when set.
func (c *Client) Put(ctx context.Context, path string, body io.Reader, size int64, h Headers, ifNoneMatch, ifMatch string) error {
	p, err := cleanPath(path)
	if err != nil {
		return err
	}
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.ref(p).String(), body)
	if err != nil {
		return err
	}
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	req.Header.Set("User-Agent", "Pail")
	req.ContentLength = size
	for k, v := range map[string]string{
		"Content-Type":        h.ContentType,
		"Content-Encoding":    h.ContentEncoding,
		"Content-Disposition": h.ContentDisposition,
		"Content-Language":    h.ContentLanguage,
		"Cache-Control":       h.CacheControl,
		"Expires":             h.Expires,
	} {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	if m := strongETag(ifMatch); m != "" {
		req.Header.Set("If-Match", m)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		resp.Body.Close()
		return nil
	default:
		return statusError("PUT", req, resp)
	}
}

// strongETag returns etag when it can be compared strongly; a weak ETag
// (W/"...") never matches If-Match, so it is left out instead of failing
// every conditional read.
func strongETag(etag string) string {
	if strings.HasPrefix(etag, "W/") || strings.HasPrefix(etag, "w/") {
		return ""
	}
	return etag
}

// Notes is the dead property namespace of Pail's WebDAV notes.
const notesNS = "urn:pail:ns"

func xmlEscapeText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// SetNotes records the modification time and compression marker of Pail's
// uploads as dead properties; compression may be empty. A server that does not
// keep dead properties returns an error the caller may ignore.
func (c *Client) SetNotes(ctx context.Context, path string, t time.Time, compression string) error {
	p, err := cleanPath(path)
	if err != nil {
		return err
	}
	props := `<P:pail-mtime>` + t.UTC().Format(time.RFC3339Nano) + `</P:pail-mtime>`
	if compression != "" {
		props += `<P:pail-compression>` + xmlEscapeText(compression) + `</P:pail-compression>`
	}
	body := `<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:P="` + notesNS + `">
  <D:set><D:prop>` + props + `</D:prop></D:set>
</D:propertyupdate>`
	resp, err := c.do(ctx, "PROPPATCH", p, strings.NewReader(body), map[string]string{"Content-Type": "application/xml; charset=utf-8"})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusMultiStatus, http.StatusOK:
	default:
		return &StatusError{Method: "PROPPATCH", URL: resp.Request.URL.String(), Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	var ms multiStatus
	if err := xml.Unmarshal(b, &ms); err != nil {
		return nil // a 2xx answer is a success even with an odd body
	}
	for _, r := range ms.Responses {
		for _, ps := range r.Propstat {
			if !strings.Contains(ps.Status, " 2") && ps.Status != "" {
				return fmt.Errorf("PROPPATCH %s: %s", r.Href, strings.TrimSpace(ps.Status))
			}
		}
	}
	return nil
}

// ---- modifying ----------------------------------------------------------------------------

// Mkcol creates the collection path. Existence is a 405, see IsExists.
func (c *Client) Mkcol(ctx context.Context, path string) error {
	p, err := cleanPath(path)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, "MKCOL", p, nil, nil)
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusCreated, http.StatusOK, http.StatusNoContent:
		resp.Body.Close()
		return nil
	default:
		return statusError("MKCOL", resp.Request, resp)
	}
}

// EnsureDir creates path and every missing collection above it. An existing
// collection is not an error.
func (c *Client) EnsureDir(ctx context.Context, path string) error {
	p, err := cleanPath(path)
	if err != nil {
		return err
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return nil
	}
	segs := strings.Split(p, "/")
	for i := range segs {
		sub := strings.Join(segs[:i+1], "/")
		if err := c.Mkcol(ctx, sub); err != nil && !IsExists(err) {
			return err
		}
	}
	return nil
}

// Delete removes path. A missing path is not an error.
func (c *Client) Delete(ctx context.Context, path string) error {
	p, err := cleanPath(path)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodDelete, p, nil, nil)
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		resp.Body.Close()
		return nil
	case http.StatusNotFound, http.StatusGone:
		resp.Body.Close()
		return nil
	case http.StatusMultiStatus:
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
		var ms multiStatus
		if xml.Unmarshal(b, &ms) == nil {
			for _, r := range ms.Responses {
				for _, ps := range r.Propstat {
					if !strings.Contains(ps.Status, " 2") && ps.Status != "" {
						return fmt.Errorf("DELETE %s: %s", r.Href, strings.TrimSpace(ps.Status))
					}
				}
			}
		}
		return nil
	default:
		return statusError("DELETE", resp.Request, resp)
	}
}

// Copy and Move ask the server to duplicate or relocate src to dst. With
// overwrite false an existing dst is a conflict (412). Parent collections of
// dst must exist (see EnsureDir).
func (c *Client) Copy(ctx context.Context, src, dst string, overwrite bool) error {
	return c.copyMove(ctx, "COPY", src, dst, overwrite)
}

func (c *Client) Move(ctx context.Context, src, dst string, overwrite bool) error {
	return c.copyMove(ctx, "MOVE", src, dst, overwrite)
}

func (c *Client) copyMove(ctx context.Context, method, src, dst string, overwrite bool) error {
	s, err := cleanPath(src)
	if err != nil {
		return err
	}
	d, err := cleanPath(dst)
	if err != nil {
		return err
	}
	h := map[string]string{
		"Destination": c.ref(d).String(),
		"Overwrite":   "F",
	}
	if overwrite {
		h["Overwrite"] = "T"
	}
	resp, err := c.do(ctx, method, s, nil, h)
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusCreated, http.StatusNoContent, http.StatusOK:
		resp.Body.Close()
		return nil
	default:
		return statusError(method, resp.Request, resp)
	}
}
