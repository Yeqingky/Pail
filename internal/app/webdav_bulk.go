package app

import (
	"context"
	"sort"
	"strings"

	"github.com/DejavuMoe/Pail/internal/webdav"
)

// WebDAV has no batches, versions or server-side copies of part of a
// collection: deletes walk a folder and remove its files and collections one
// by one, and copies and moves walk the source and copy each file with COPY or
// MOVE.

// ---- delete ------------------------------------------------------------------------------

// webdavDelete starts the delete task of a Selection on a WebDAV account.
// Selection.All and folder keys delete the folder itself together with what
// it holds; explicit keys delete one file or collection.
func (s *Service) webdavDelete(sel Selection) (string, error) {
	const op = "Delete"
	if len(sel.Versions) > 0 {
		return "", invalid(op, "WebDAV has no object versions")
	}
	scope, err := bkBuildScope(op, sel, false, false)
	if err != nil {
		return "", err
	}
	return s.submit(s.davDeleteSpec(sel.Location, scope, bkTitle("Delete", sel))), nil
}

// webdavEmpty starts the task that removes everything in a WebDAV bucket.
func (s *Service) webdavEmpty(accountID, bucket string) (string, error) {
	const op = "EmptyBucket"
	loc := Location{AccountID: accountID, Bucket: bucket}
	if err := checkLocation(op, loc, true); err != nil {
		return "", err
	}
	scope := bkScope{Scans: []bkScan{{Prefix: ""}}}
	return s.submit(s.davDeleteSpec(loc, scope, "Empty bucket "+bucket)), nil
}

func (s *Service) davDeleteSpec(loc Location, scope bkScope, title string) taskSpec {
	return taskSpec{
		Kind: KindOther, Title: title, Detail: davURL(loc),
		Work: func(ctx context.Context, r *run) error {
			c, err := s.webdavClient(ctx, loc.AccountID)
			if err != nil {
				return err
			}
			return s.davRunDelete(ctx, r, c, scope)
		},
		Retry: func(failed []ItemResult) (taskSpec, bool) {
			var keys []string
			seen := map[string]bool{}
			for _, it := range failed {
				if it.Key == bkRemainderKey || seen[it.Key] {
					continue
				}
				seen[it.Key] = true
				keys = append(keys, it.Key)
			}
			if len(keys) == 0 {
				return taskSpec{}, false
			}
			next, err := bkBuildScope("Delete", Selection{Location: loc, Keys: keys}, false, false)
			if err != nil {
				return taskSpec{}, false
			}
			return s.davDeleteSpec(loc, next, title), true
		},
	}
}

func (s *Service) davRunDelete(ctx context.Context, r *run, c *webdav.Client, scope bkScope) error {
	r.SetTotal(0, 0)
	for _, o := range scope.Objs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.Delete(ctx, o.Key); err != nil {
			r.Item(bkFail(ctx, ItemResult{Key: o.Key}, classifyDAV("Delete", err)))
			continue
		}
		r.Item(ItemResult{Key: o.Key, Status: ItemSucceeded})
	}
	for _, sc := range scope.Scans {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.davDeleteTree(ctx, r, c, sc.Prefix)
	}
	return ctx.Err()
}

// davDeleteTree deletes every file below prefix, then every collection from
// the deepest up, then the prefix itself when it is a folder (not the root).
func (s *Service) davDeleteTree(ctx context.Context, r *run, c *webdav.Client, prefix string) {
	var dirs []string
	failed := map[string]bool{}
	err := c.Walk(ctx, prefix, func(e webdav.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Collection {
			dirs = append(dirs, e.Path)
			return nil
		}
		size := e.Size
		if size < 0 {
			size = 0
		}
		r.AddTotal(size, 1)
		if err := c.Delete(ctx, e.Path); err != nil {
			r.Item(bkFail(ctx, ItemResult{Key: e.Path}, classifyDAV("Delete", err)))
			markParents(failed, e.Path)
			return nil
		}
		r.AddBytes(e.Size)
		r.Item(ItemResult{Key: e.Path, Status: ItemSucceeded})
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Item(bkFail(ctx, ItemResult{Key: prefix}, classifyDAV("Delete", err)))
		return
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if failed[d] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return
		}
		if err := c.Delete(ctx, d); err != nil {
			r.Item(bkFail(ctx, ItemResult{Key: d}, classifyDAV("Delete", err)))
			markParents(failed, d)
		}
	}
	if prefix == "" {
		return
	}
	root := strings.TrimSuffix(prefix, "/") + "/"
	if failed[root] {
		return
	}
	if err := ctx.Err(); err != nil {
		return
	}
	if err := c.Delete(ctx, root); err != nil {
		r.Item(bkFail(ctx, ItemResult{Key: root}, classifyDAV("Delete", err)))
		return
	}
	r.Item(ItemResult{Key: root, Status: ItemSucceeded})
}

// markParents marks every collection above the path of a failed item, so that
// a collection that still holds a failure is never deleted.
func markParents(failed map[string]bool, key string) {
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			failed[key[:i+1]] = true
		}
	}
}

// ---- copy and move -----------------------------------------------------------------------

// webdavCopy starts the copy or move task of a selection between folders of
// one WebDAV account.
func (s *Service) webdavCopy(sel Selection, dest Location, opt CopyOptions) (string, error) {
	op, verb := "Copy", "Copy"
	if opt.Move {
		op, verb = "Move", "Move"
	}
	if len(sel.Versions) > 0 {
		return "", invalid(op, "WebDAV has no object versions")
	}
	if err := checkLocation(op, dest, true); err != nil {
		return "", err
	}
	if sel.AccountID != dest.AccountID {
		return "", opErr(op, ErrUnsupported, "copying between WebDAV and another account is not supported")
	}
	if opt.Conflict == "" {
		opt.Conflict = ConflictSkip
	}
	if !opt.Conflict.Valid() {
		return "", invalid(op, "unknown conflict policy %q", opt.Conflict)
	}
	scope, err := bkBuildScope(op, sel, false, true)
	if err != nil {
		return "", err
	}
	if dest.Prefix == sel.Prefix {
		return "", invalid(op, "the destination is the same folder as the source")
	}
	for _, sc := range scope.Scans {
		if strings.HasPrefix(dest.Prefix, sc.Prefix) {
			return "", invalid(op, "cannot %s a folder into itself", strings.ToLower(verb))
		}
	}
	title := bkTitle(verb, sel)
	if opt.Move {
		title = bkTitle("Move", sel)
	}
	return s.submit(s.davCopySpec(sel.Location, dest, scope, opt, title)), nil
}

func (s *Service) davCopySpec(src, dest Location, scope bkScope, opt CopyOptions, title string) taskSpec {
	verb := "Copy"
	if opt.Move {
		verb = "Move"
	}
	return taskSpec{
		Kind: KindOther, Title: title,
		Detail: davURL(src) + " -> " + davURL(dest),
		Work: func(ctx context.Context, r *run) error {
			c, err := s.webdavClient(ctx, src.AccountID)
			if err != nil {
				return err
			}
			p := &davCopyPlan{src: src, dest: dest, policy: opt.Conflict, move: opt.Move}
			r.SetTotal(0, 0)
			for _, o := range scope.Objs {
				if err := ctx.Err(); err != nil {
					return err
				}
				p.one(ctx, r, c, o)
			}
			for _, sc := range scope.Scans {
				if err := ctx.Err(); err != nil {
					return err
				}
				p.tree(ctx, r, c, sc.Prefix)
			}
			return ctx.Err()
		},
		Retry: func(failed []ItemResult) (taskSpec, bool) {
			var keys []string
			seen := map[string]bool{}
			for _, it := range failed {
				if it.Key == bkRemainderKey || seen[it.Key] {
					continue
				}
				seen[it.Key] = true
				keys = append(keys, it.Key)
			}
			if len(keys) == 0 {
				return taskSpec{}, false
			}
			next, err := bkBuildScope(verb, Selection{Location: src, Keys: keys}, false, true)
			if err != nil {
				return taskSpec{}, false
			}
			return s.davCopySpec(src, dest, next, opt, title), true
		},
	}
}

type davCopyPlan struct {
	src, dest Location
	policy    ConflictPolicy
	move      bool
}

// destKey maps a source key below the source prefix into the destination
// prefix; false when the key is not inside it.
func (p *davCopyPlan) destKey(key string) (string, bool) {
	if !strings.HasPrefix(key, p.src.Prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(key, p.src.Prefix)
	return p.dest.Prefix + rel, true
}

func (p *davCopyPlan) one(ctx context.Context, r *run, c *webdav.Client, o bkObj) {
	res := ItemResult{Key: o.Key}
	dst, ok := p.destKey(o.Key)
	if !ok {
		r.Item(bkFailf(res, "%q is not inside %q", o.Key, p.src.Prefix))
		return
	}
	if dst == o.Key {
		r.Item(bkFailf(res, "the destination is the same as the source"))
		return
	}
	if !o.Resolved {
		e, err := c.Stat(ctx, o.Key)
		if err != nil {
			r.Item(bkFail(ctx, res, classifyDAV("Head", err)))
			return
		}
		o.Size, o.ETag, o.Modified = e.Size, e.ETag, e.Modified
	}
	if o.Size < 0 {
		o.Size = 0
	}
	r.AddTotal(o.Size, 1)
	p.copyFile(ctx, r, c, o, dst, res)
}

// copyFile copies or moves one file with the conflict policy of the plan.
func (p *davCopyPlan) copyFile(ctx context.Context, r *run, c *webdav.Client, o bkObj, dst string, res ItemResult) {
	target, overwrite, skip, err := p.decide(ctx, c, dst, o)
	if err != nil {
		r.Item(bkFail(ctx, res, err))
		return
	}
	if skip {
		r.Item(ItemResult{Key: res.Key, Status: ItemSkipped, Err: "destination exists"})
		return
	}
	if err := c.EnsureDir(ctx, parentDir(target)); err != nil {
		r.Item(bkFail(ctx, res, classifyDAV("Copy", err)))
		return
	}
	var cerr error
	if p.move {
		cerr = c.Move(ctx, o.Key, target, overwrite)
	} else {
		cerr = c.Copy(ctx, o.Key, target, overwrite)
	}
	if cerr != nil {
		r.Item(bkFail(ctx, res, classifyDAV("Copy", cerr)))
		return
	}
	r.AddBytes(o.Size)
	r.Item(ItemResult{Key: res.Key, Status: ItemSucceeded})
}

// decide resolves the conflict policy for one file and returns the target
// key. overwrite=true tells the server to replace the target, false to fail on
// an existing one.
func (p *davCopyPlan) decide(ctx context.Context, c *webdav.Client, dst string, o bkObj) (target string, overwrite, skip bool, err error) {
	if p.policy == ConflictOverwrite {
		return dst, true, false, nil
	}
	h, err := davHead(ctx, c, dst)
	if err != nil {
		return "", false, false, err
	}
	if !h.exists {
		return dst, false, false, nil
	}
	switch p.policy {
	case ConflictSkip:
		return dst, false, true, nil
	case ConflictNewer:
		remote := h.modified
		if remote.IsZero() {
			remote = o.Modified
		}
		if o.Modified.After(remote) {
			return dst, true, false, nil
		}
		return dst, false, true, nil
	case ConflictDifferentSize:
		if o.Size != h.size {
			return dst, true, false, nil
		}
		return dst, false, true, nil
	case ConflictRename:
		// dst exists; the first free "name (n).ext" next to it is the target.
		for n := 1; n <= maxRenameAttempts; n++ {
			cand := numberedKey(dst, n)
			t, herr := davHead(ctx, c, cand)
			if herr != nil {
				return "", false, false, herr
			}
			if !t.exists {
				return cand, false, false, nil
			}
		}
		return "", false, false, opErr("ResolveConflict", ErrConflict, "no free name for %q after %d attempts", dst, maxRenameAttempts)
	}
	return "", false, false, invalid("ResolveConflict", "unknown conflict policy %q", p.policy)
}

// tree copies or moves a folder, one file at a time. Folders are created at
// the destination; a move removes the source folders that end up empty.
func (p *davCopyPlan) tree(ctx context.Context, r *run, c *webdav.Client, prefix string) {
	dstRoot := p.dest.Prefix + strings.TrimPrefix(prefix, p.src.Prefix)
	var dirs []string
	err := c.Walk(ctx, prefix, func(e webdav.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Collection {
			d := p.dest.Prefix + strings.TrimPrefix(e.Path, p.src.Prefix)
			if err := c.EnsureDir(ctx, d); err != nil {
				r.Item(bkFail(ctx, ItemResult{Key: e.Path}, classifyDAV("Copy", err)))
				return nil
			}
			dirs = append(dirs, e.Path)
			return nil
		}
		dst, ok := p.destKey(e.Path)
		if !ok {
			r.Item(bkFailf(ItemResult{Key: e.Path}, "%q is not inside %q", e.Path, p.src.Prefix))
			return nil
		}
		size := e.Size
		if size < 0 {
			size = 0
		}
		r.AddTotal(size, 1)
		p.copyFile(ctx, r, c, davObj(e), dst, ItemResult{Key: e.Path})
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Item(bkFail(ctx, ItemResult{Key: prefix}, classifyDAV("Copy", err)))
		return
	}
	if err := c.EnsureDir(ctx, strings.TrimSuffix(dstRoot, "/")); err != nil {
		r.Item(bkFail(ctx, ItemResult{Key: prefix}, classifyDAV("Copy", err)))
		return
	}
	if p.move {
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
		for _, d := range dirs {
			es, err := c.List(ctx, d)
			if err == nil && len(es) == 0 {
				_ = c.Delete(ctx, d)
			}
		}
		if prefix != "" {
			es, err := c.List(ctx, prefix)
			if err == nil && len(es) == 0 {
				_ = c.Delete(ctx, prefix)
			}
		}
	}
}

func parentDir(key string) string {
	trimmed := strings.TrimSuffix(key, "/")
	if i := strings.LastIndexByte(trimmed, '/'); i >= 0 {
		return trimmed[:i]
	}
	return ""
}

// davURL names a WebDAV location in a task or error: the account's endpoint
// with the prefix appended.
func davURL(loc Location) string {
	return "webdav://" + loc.Bucket + "/" + loc.Prefix
}

// webdavRename starts the task that moves one object or folder to newName in
// its own folder.
func (s *Service) webdavRename(loc Location, key, newName string) (string, error) {
	spec, err := s.davRenameSpec(loc, key, newName)
	if err != nil {
		return "", err
	}
	return s.submit(spec), nil
}

func (s *Service) davRenameSpec(loc Location, key, newName string) (taskSpec, error) {
	const op = "Rename"
	folder := strings.HasSuffix(key, "/")
	trimmed := strings.TrimSuffix(key, "/")
	if trimmed == "" {
		return taskSpec{}, invalid(op, "nothing to rename")
	}
	parent := ""
	if i := strings.LastIndexByte(trimmed, '/'); i >= 0 {
		parent = trimmed[:i+1]
	}
	from := key
	if folder {
		from = trimmed + "/"
	}
	to := parent + newName
	if folder {
		to += "/"
	}
	title := "Rename " + entryName(key) + " to " + newName
	return taskSpec{
		Kind: KindOther, Title: title, Detail: davURL(loc),
		Work: func(ctx context.Context, r *run) error {
			c, err := s.webdavClient(ctx, loc.AccountID)
			if err != nil {
				return err
			}
			if p := parentDir(to); p != "" {
				if err := c.EnsureDir(ctx, p); err != nil {
					return classifyDAV(op, err)
				}
			}
			if err := c.Move(ctx, from, to, false); err != nil {
				r.Item(bkFail(ctx, ItemResult{Key: key}, classifyDAV(op, err)))
				return nil
			}
			r.Item(ItemResult{Key: key, Status: ItemSucceeded})
			return nil
		},
		Retry: func([]ItemResult) (taskSpec, bool) {
			next, err := s.davRenameSpec(loc, key, newName)
			if err != nil {
				return taskSpec{}, false
			}
			return next, true
		},
	}, nil
}
