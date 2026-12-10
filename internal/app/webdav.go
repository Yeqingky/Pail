package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/DejavuMoe/Pail/internal/rules"
	"github.com/DejavuMoe/Pail/internal/storage"
	"github.com/DejavuMoe/Pail/internal/webdav"
)

// WebDAV accounts present their endpoint as one bucket: the last segment of
// its path, else its host. Keys are paths below that endpoint.

// providerOf returns the provider of a saved account ("" when it is unknown).
func (s *Service) providerOf(accountID string) string {
	rec, ok := s.account(accountID)
	if !ok {
		return ""
	}
	return rec.Provider
}

// isWebDAV reports whether accountID is a WebDAV account.
func (s *Service) isWebDAV(accountID string) bool {
	return s.providerOf(accountID) == ProviderWebDAV
}

// webdavRoot returns the bucket name of a WebDAV account: the last segment of
// the endpoint's path, else its host. The root collection itself is the rest
// of the URL, also when the name comes from the host.
func webdavRoot(ac Account) (string, error) {
	u, err := url.Parse(ac.Endpoint)
	if err != nil || u.Host == "" {
		return "", errors.New("the WebDAV endpoint is not a URL")
	}
	base := strings.TrimRight(u.Path, "/")
	if base != "" {
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			return base[i+1:], nil
		}
		return strings.TrimPrefix(base, "/"), nil
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("the WebDAV endpoint has no host")
	}
	return host, nil
}

// webdavRootOf is webdavRoot for a saved account.
func (s *Service) webdavRootOf(accountID string) (string, error) {
	rec, ok := s.account(accountID)
	if !ok {
		return "", opErr("", ErrNotFound, "no account %q", accountID)
	}
	return webdavRoot(rec.Account)
}

// classifyDAV translates a WebDAV failure into an OpError with the kind the
// UI shows a message and recovery hint for.
func classifyDAV(op string, err error) error {
	if err == nil {
		return nil
	}
	var oe *OpError
	if errors.As(err, &oe) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return opErr(op, ErrCanceled, "canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return opErr(op, ErrNetwork, "the request timed out")
	}
	var se *webdav.StatusError
	if errors.As(err, &se) {
		msg := fmt.Sprintf("the server answered %d (%s)", se.Status, http.StatusText(se.Status))
		if se.Body != "" {
			msg += ": " + se.Body
		}
		switch se.Status {
		case 400, 422:
			return opErr(op, ErrInvalid, "%s", msg)
		case 401, 403:
			return opErr(op, ErrAccessDenied, "%s", msg)
		case 404, 410:
			return opErr(op, ErrNotFound, "%s", msg)
		case 405, 501:
			return opErr(op, ErrUnsupported, "%s", msg)
		case 409, 412, 423:
			return opErr(op, ErrConflict, "%s", msg)
		case 507:
			return opErr(op, ErrOther, "the server has no room left: %s", msg)
		}
		return opErr(op, ErrOther, "%s", msg)
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return opErr(op, ErrNetwork, "%v", err)
	}
	return opErr(op, ErrOther, "%v", err)
}

// webdavTestAcct checks the endpoint of a (not yet saved) WebDAV account by
// reading the properties of its root collection. proxy is the account's
// effective proxy, resolved by TestAccount.
func (s *Service) webdavTestAcct(ctx context.Context, a Account, sec Secrets, proxy string) error {
	cfg := webdavConfig(a, sec, proxy, s.Settings().HTTP1Only)
	c, err := webdav.New(cfg)
	if err != nil {
		return classifyDAV("TestAccount", err)
	}
	ctx, cancel := context.WithTimeout(ctx, testAccountTimeout)
	defer cancel()
	e, err := c.Stat(ctx, "")
	if err != nil {
		return classifyDAV("TestAccount", err)
	}
	if !e.Collection {
		return invalid("TestAccount", "the endpoint is not a WebDAV folder")
	}
	return nil
}

// listWebDAV is List for a WebDAV account. WebDAV has no continuation tokens:
// the response holds the whole folder.
func (s *Service) listWebDAV(ctx context.Context, op string, loc Location, opt ListOptions) (Page, error) {
	if err := checkLocation(op, loc, true); err != nil {
		return Page{}, err
	}
	c, err := s.webdavClient(ctx, loc.AccountID)
	if err != nil {
		return Page{}, err
	}
	page := Page{}
	if opt.Flat {
		err = c.Walk(ctx, loc.Prefix, func(e webdav.Entry) error {
			page.Entries = append(page.Entries, davListingEntry(e))
			return nil
		})
	} else {
		var es []webdav.Entry
		es, err = c.List(ctx, loc.Prefix)
		if err == nil {
			page.Entries = make([]Entry, 0, len(es))
			for _, e := range es {
				page.Entries = append(page.Entries, davListingEntry(e))
			}
		}
	}
	if err != nil {
		return Page{}, classifyDAV(op, err)
	}
	return page, nil
}

// davObj is a listing entry as the bulk and download engines see an object.
func davObj(e webdav.Entry) bkObj {
	o := bkObj{Key: e.Path, Size: e.Size, Modified: e.Modified, ETag: e.ETag, Resolved: true}
	if e.Collection {
		o.Size = 0
	} else if !e.SizeKnown {
		o.Size = -1 // the server did not say; checks must not assume 0
	}
	return o
}

func davListingEntry(e webdav.Entry) Entry {
	return Entry{
		Key: e.Path, Name: e.Name, Folder: e.Collection,
		Size: e.Size, Modified: e.Modified, ETag: e.ETag,
	}
}

// headWebDAV is Head for a WebDAV account. A collection is reported like a
// zero-size entry; properties S3 knows (metadata, tags, storage class,
// encryption) do not exist there.
func (s *Service) headWebDAV(ctx context.Context, op string, loc Location, key, versionID string) (ObjectInfo, error) {
	if versionID != "" {
		return ObjectInfo{}, opErr(op, ErrUnsupported, "WebDAV has no object versions")
	}
	if err := checkLocation(op, loc, true); err != nil {
		return ObjectInfo{}, err
	}
	c, err := s.webdavClient(ctx, loc.AccountID)
	if err != nil {
		return ObjectInfo{}, err
	}
	e, err := c.Stat(ctx, key)
	if err != nil {
		return ObjectInfo{}, classifyDAV(op, err)
	}
	info := ObjectInfo{
		Key: key, ETag: e.ETag, Size: e.Size, Modified: e.Modified,
		ContentType: e.ContentType, Metadata: map[string]string{},
		Headers:        []Header{{headerNames[0], e.ContentType}},
		ReadOnlyReason: "WebDAV objects do not support editing these properties",
	}
	if e.Collection {
		info.Size = 0
	}
	info.TagsErr = opErr("Tags", ErrUnsupported, "WebDAV has no object tags")
	return info, nil
}

// openWebDAV is OpenObject for a WebDAV account.
func (s *Service) openWebDAV(ctx context.Context, op string, loc Location, key, versionID string) (io.ReadCloser, int64, error) {
	if versionID != "" {
		return nil, 0, opErr(op, ErrUnsupported, "WebDAV has no object versions")
	}
	if err := checkLocation(op, loc, true); err != nil {
		return nil, 0, err
	}
	c, err := s.webdavClient(ctx, loc.AccountID)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.Get(ctx, key, "", 0)
	if err != nil {
		return nil, 0, classifyDAV(op, err)
	}
	return resp.Body, resp.ContentLength, nil
}

// davDownload streams one object into w and reports the number of bytes
// written. The ETag guard keeps a changed object from being published.
func (s *Service) davDownload(ctx context.Context, c *webdav.Client, j downloadJob, w io.Writer, progress func(int64)) (int64, error) {
	resp, err := c.Get(ctx, j.Key, j.ETag, 0)
	if err != nil {
		return 0, classifyDAV("Download", err)
	}
	limited := storage.Throttle(ctx, resp.Body, false)
	defer limited.Close()
	if resp.ContentLength >= 0 && j.Size >= 0 && resp.ContentLength != j.Size {
		return 0, opErr("Download", ErrConflict, "%q has %d bytes instead of the %d listed; nothing was saved", j.Key, resp.ContentLength, j.Size)
	}
	n, err := io.Copy(w, &progressReader{r: limited, cb: progress})
	if err != nil {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		return n, opErr("Download", ErrNetwork, "reading %q failed: %v", j.Key, err)
	}
	if j.Size >= 0 && n > j.Size {
		return n, opErr("Download", ErrConflict, "%q has more bytes than the %d listed; nothing was saved", j.Key, j.Size)
	}
	return n, nil
}

// progressReader reports the cumulative bytes read.
type progressReader struct {
	r  io.Reader
	n  int64
	cb func(int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.n += int64(n)
		p.cb(p.n)
	}
	return n, err
}

// ---- upload ------------------------------------------------------------------------------

// runUploadDAV uploads one file or empty folder to a WebDAV account. The
// endpoint has no multipart writing, versions or user metadata: a file is one
// PUT, a folder one MKCOL, and the conflict policy is resolved with PROPFIND.
func (s *Service) runUploadDAV(ctx context.Context, r *run, j uploadJob) error {
	const op = "Upload"
	c, err := s.webdavClient(ctx, j.Dest.AccountID)
	if err != nil {
		return err
	}
	if j.Sync != nil {
		return opErr(op, ErrUnsupported, "sync jobs are not available for WebDAV accounts")
	}
	if j.Folder {
		return s.davUploadFolder(ctx, r, c, j)
	}
	f, err := os.Open(j.Local)
	if err != nil {
		return classify(op, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return classify(op, err)
	}
	if !fi.Mode().IsRegular() {
		return invalid(op, "%s is not a regular file", j.Local)
	}
	size, mtime := fi.Size(), fi.ModTime()
	r.SetTotal(size, 1)

	var opts rules.UploadOptions
	if !j.NoRules {
		if opts, err = s.PreviewUploadRules(j.Dest.Bucket, j.Key); err != nil {
			return err
		}
	}
	if len(opts.Metadata) > 0 || opts.StorageClass != "" || opts.SSE != nil {
		return opErr(op, ErrUnsupported, "the upload rules of %q set metadata, a storage class or encryption, which WebDAV does not support", j.Key)
	}
	h := webdav.Headers{}
	for k, v := range opts.Headers {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Type":
			h.ContentType = v
		case "Content-Encoding":
			h.ContentEncoding = v
		case "Content-Disposition":
			h.ContentDisposition = v
		case "Content-Language":
			h.ContentLanguage = v
		case "Cache-Control":
			h.CacheControl = v
		case "Expires":
			if _, err := http.ParseTime(v); err != nil {
				return invalid(op, "rule header Expires %q is not a valid HTTP date", v)
			}
			h.Expires = v
		}
	}

	finalKey := j.Key
	comp := opts.Compression
	if comp != nil {
		switch comp.Method {
		case "gzip":
			if h.ContentEncoding != "" && !strings.EqualFold(h.ContentEncoding, "identity") {
				return invalid(op, "%v", errGzipEncodingConflict)
			}
			h.ContentEncoding = "gzip"
		case "zip":
			if h.ContentEncoding != "" {
				return invalid(op, "a rule sets Content-Encoding and also asks for ZIP compression")
			}
			finalKey += ".zip"
			h.ContentType = "application/zip"
		default:
			return invalid(op, "unsupported compression method %q", comp.Method)
		}
	}
	if h.ContentType == "" {
		h.ContentType = s.ContentTypeFor(j.Local)
	}

	var (
		body     io.ReadSeeker = f
		bodySize               = size
		spooled  *os.File
	)
	defer func() {
		if spooled != nil {
			spooled.Close()
			os.Remove(spooled.Name())
		}
	}()
	compress := func() error {
		if comp == nil || spooled != nil {
			return nil
		}
		return r.withPhase(PhaseCompressing, func() error {
			sp, n, err := s.spoolCompressed(ctx, f, j.Local, comp)
			if err != nil {
				return classify(op, err)
			}
			spooled, body, bodySize = sp, sp, n
			r.SetTotal(n, 1)
			return nil
		})
	}
	// The rename and newer policies need the artifact size or the time only
	// after a decision; different_size needs it to decide, so compress first.
	if j.Policy == ConflictDifferentSize {
		if err := compress(); err != nil {
			return err
		}
	}

	mtimeMeta := mtime.UTC().Format(time.RFC3339Nano)
	identical := func(key string, h remoteHead) (bool, error) {
		// A compressed artifact has another size than the local file; the
		// property still records the source's time.
		if err := compress(); err != nil {
			return false, err
		}
		return h.size == bodySize && h.meta[mtimeMetaKey] == mtimeMeta, nil
	}
	dec, err := davDecide(ctx, c, finalKey, j.Policy, bodySize, mtime, identical)
	if err != nil {
		return err
	}
	if dec.skip() {
		r.Item(ItemResult{Key: finalKey, Status: ItemSkipped, Err: dec.reason()})
		return nil
	}
	if err := compress(); err != nil {
		return err
	}
	r.SetTotal(bodySize, 1)
	if err := s.davEnsureDir(ctx, j.Dest.AccountID, c, path.Dir(finalKey)); err != nil {
		return classifyDAV(op, err)
	}
	r.SetPhase(PhaseNone)
	put := func() error {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return classify(op, err)
		}
		limited := storage.Throttle(ctx, io.NopCloser(&progressReader{r: body, cb: r.SetBytes}), true)
		defer limited.Close()
		return c.Put(ctx, dec.Key, limited, bodySize, h, ifNone(dec), dec.ifMatch())
	}
	writeErr := put()
	if writeErr != nil {
		// A 409 means the parent collection vanished behind the cache; create
		// it again and repeat the write once.
		if st, ok := webdav.Status(writeErr); ok && st == http.StatusConflict {
			s.davForgetDir(j.Dest.AccountID, path.Dir(dec.Key))
			if err := s.davEnsureDir(ctx, j.Dest.AccountID, c, path.Dir(dec.Key)); err != nil {
				return classifyDAV(op, err)
			}
			writeErr = put()
		}
	}
	if writeErr != nil {
		if st, _ := webdav.Status(writeErr); st == http.StatusPreconditionFailed {
			return opErr(op, ErrConflict, "%q changed after the conflict check; nothing was written", dec.Key)
		}
		return classifyDAV(op, writeErr)
	}
	r.SetPhase(PhaseFinishing)
	r.SetBytes(bodySize)
	// The local time lets a rename policy recognize the same file on a rescan;
	// the compression marker lets a download decode what Pail compressed.
	// Servers without dead properties simply ignore the properties.
	marker := ""
	if comp != nil {
		switch comp.Method {
		case "gzip":
			marker = "gzip"
		case "zip":
			marker = "zip"
			if comp.PasswordRef != "" {
				marker = "aes-zip"
			}
		}
	} else if strings.EqualFold(strings.TrimSpace(h.ContentEncoding), "gzip") {
		// A rule that stamps a gzip body as Content-Encoding: gzip gets the
		// same auto-decode marker the S3 path reads from the header.
		marker = "gzip"
	}
	_ = c.SetNotes(ctx, dec.Key, mtime, marker)
	r.Item(ItemResult{Key: dec.Key, Status: ItemSucceeded})
	return nil
}

// davUploadFolder creates one empty folder (MKCOL).
func (s *Service) davUploadFolder(ctx context.Context, r *run, c *webdav.Client, j uploadJob) error {
	const op = "Upload"
	key := strings.TrimSuffix(j.Key, "/")
	if key == "" {
		return invalid(op, "a folder upload needs a name")
	}
	if j.Policy != ConflictOverwrite {
		e, err := c.Stat(ctx, key)
		switch {
		case err == nil && e.Collection:
			r.Item(ItemResult{Key: j.Key, Status: ItemSkipped, Err: "folder already exists"})
			return nil
		case err == nil:
			return opErr(op, ErrConflict, "%q exists and is not a folder", key)
		case !webdav.IsNotFound(err):
			return classifyDAV(op, err)
		}
	}
	if err := c.EnsureDir(ctx, key); err != nil {
		return classifyDAV(op, err)
	}
	r.Item(ItemResult{Key: j.Key, Status: ItemSucceeded})
	return nil
}

// davEnsureDir creates dir and its missing parents once per account and
// folder; the cache is dropped when an upload finds the folder missing.
func (s *Service) davEnsureDir(ctx context.Context, accountID string, c *webdav.Client, dir string) error {
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" || dir == "." {
		return nil
	}
	cacheKey := accountID + "/" + dir
	s.mu.Lock()
	_, known := s.davDirs[cacheKey]
	s.mu.Unlock()
	if known {
		return nil
	}
	if err := c.EnsureDir(ctx, dir); err != nil {
		return err
	}
	s.mu.Lock()
	if s.davDirs == nil {
		s.davDirs = map[string]struct{}{}
	}
	s.davDirs[cacheKey] = struct{}{}
	s.mu.Unlock()
	return nil
}

func (s *Service) davForgetDir(accountID, dir string) {
	s.mu.Lock()
	delete(s.davDirs, accountID+"/"+strings.TrimSuffix(dir, "/"))
	s.mu.Unlock()
}

// ifNone is the If-None-Match value of a decision.
func ifNone(d conflictDecision) string {
	if d.createOnly() {
		return "*"
	}
	return ""
}

// davDecide mirrors decideConflict over WebDAV PROPFIND. identical reports
// whether an existing file is known to be the same upload (size and recorded
// pail-mtime), which is what keeps the rename policy idempotent.
func davDecide(ctx context.Context, c *webdav.Client, key string, policy ConflictPolicy, size int64, modified time.Time,
	identical func(string, remoteHead) (bool, error)) (conflictDecision, error) {
	const op = "ResolveConflict"
	if policy == ConflictOverwrite {
		return conflictDecision{Key: key}, nil
	}
	h, err := davHead(ctx, c, key)
	if err != nil {
		return conflictDecision{}, err
	}
	if !h.exists {
		return createOnlyKey(key), nil
	}
	switch policy {
	case ConflictSkip:
		return skipKey(key, "destination exists"), nil
	case ConflictNewer:
		remote := modified
		if v := h.meta[mtimeMetaKey]; v != "" {
			if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
				remote = t
			}
		}
		if modified.After(remote) {
			return ifMatchKey(key, h.etag), nil
		}
		return skipKey(key, "destination is not older"), nil
	case ConflictDifferentSize:
		if size != h.size {
			return ifMatchKey(key, h.etag), nil
		}
		return skipKey(key, "same size"), nil
	case ConflictRename:
		for n := 0; n <= maxRenameAttempts; n++ {
			cand := key
			if n > 0 {
				cand = numberedKey(key, n)
			}
			h, err := davHead(ctx, c, cand)
			if err != nil {
				return conflictDecision{}, err
			}
			if !h.exists {
				return createOnlyKey(cand), nil
			}
			same, err := identical(cand, h)
			if err != nil {
				return conflictDecision{}, err
			}
			if same {
				return skipKey(cand, "identical file exists"), nil
			}
		}
		return conflictDecision{}, opErr(op, ErrConflict, "no free name for %q after %d attempts", key, maxRenameAttempts)
	}
	return conflictDecision{}, invalid(op, "unknown conflict policy %q", policy)
}

// davHead is a PROPFIND of an upload destination; a missing key is not an
// error. The pail-mtime dead property, when the server keeps it, is exposed
// as the same metadata key the S3 path uses.
func davHead(ctx context.Context, c *webdav.Client, key string) (remoteHead, error) {
	e, err := c.Stat(ctx, key)
	if err != nil {
		if webdav.IsNotFound(err) {
			return remoteHead{}, nil
		}
		return remoteHead{}, classifyDAV("HeadObject", err)
	}
	var meta map[string]string
	if e.MTime != "" {
		meta = map[string]string{mtimeMetaKey: e.MTime}
	}
	return remoteHead{exists: true, size: e.Size, etag: e.ETag, modified: e.Modified, meta: meta}, nil
}

// webdavEstimate counts the objects a selection covers and their bytes, for
// the confirmation dialogs. It stops at the same limit as the S3 estimate.
func (s *Service) webdavEstimate(ctx context.Context, sel Selection) (Estimate, error) {
	const op = "Estimate"
	if len(sel.Versions) > 0 {
		return Estimate{}, opErr(op, ErrUnsupported, "WebDAV has no object versions")
	}
	scope, err := bkBuildScope(op, sel, false, false)
	if err != nil {
		return Estimate{}, err
	}
	c, err := s.webdavClient(ctx, sel.AccountID)
	if err != nil {
		return Estimate{}, err
	}
	var est Estimate
	add := func(size int64) bool {
		if size < 0 {
			size = 0
		}
		if est.Objects >= bkEstimateLimit {
			est.Truncated = true
			return false
		}
		est.Objects++
		est.Bytes += size
		return true
	}
	for _, o := range scope.Objs {
		e, err := c.Stat(ctx, o.Key)
		if err != nil {
			if webdav.IsNotFound(err) {
				continue
			}
			return Estimate{}, classifyDAV(op, err)
		}
		if !e.Collection && !add(e.Size) {
			return est, nil
		}
	}
	for _, sc := range scope.Scans {
		var stop bool
		err := c.Walk(ctx, sc.Prefix, func(e webdav.Entry) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if e.Collection {
				return nil
			}
			if !add(e.Size) {
				stop = true
				return errBkStop
			}
			return nil
		})
		if stop {
			return est, nil
		}
		if err != nil {
			return Estimate{}, classifyDAV(op, err)
		}
	}
	return est, nil
}
