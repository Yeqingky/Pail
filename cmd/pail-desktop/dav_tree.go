package main

import (
	"context"
	"slices"
	"strings"
	"time"

	core "github.com/DejavuMoe/Pail/internal/app"
)

// davNode is one folder of a WebDAV account's directory tree. The root is the
// endpoint itself and is not shown: its children are the top rows.
type davNode struct {
	Path, Name string // Path ends with "/"; the root's is ""
	Depth      int
	Expanded   bool
	Loaded     bool
	Loading    bool
	Err        string
	Children   []*davNode
}

// davRow is a visible folder of the tree, as the sidebar list shows it.
type davRow struct {
	Path, Name  string
	Depth       int
	Expanded    bool
	Loaded      bool
	Loading     bool
	HasChildren bool
	Err         string
}

// davTreeState is the loaded part of the tree. It is UI-thread state: loads
// answer through post and are dropped when the account, bucket or generation
// changed.
type davTreeState struct {
	Acct, Bucket string
	Gen          int
	Root         *davNode
	Nodes        map[string]*davNode
}

// davResetTree forgets the tree, and drops loads still on their way.
func (a *app) davResetTree() {
	a.dav.Gen++
	a.dav.Acct, a.dav.Bucket = "", ""
	a.dav.Root, a.dav.Nodes = nil, nil
	a.davRowsSig.Set(nil)
	a.davBusySig.Set(false)
}

// davEnsureTree makes the tree of one account and bucket, or keeps it.
func (a *app) davEnsureTree(acct, bucket string) {
	if a.dav.Root != nil && a.dav.Acct == acct && a.dav.Bucket == bucket {
		return
	}
	a.davResetTree()
	a.dav.Gen++
	a.dav.Acct, a.dav.Bucket = acct, bucket
	a.dav.Root = &davNode{Path: ""}
	a.dav.Nodes = map[string]*davNode{"": a.dav.Root}
}

// davFollow shows the folder of the scope and its ancestors, loading the next
// level when the one before it arrives.
func (a *app) davFollow(s Scope) {
	if !a.webdavAccount() || s.AccountID == "" || s.Bucket == "" {
		return
	}
	a.davEnsureTree(s.AccountID, s.Bucket)
	root := a.dav.Root
	if root == nil {
		return
	}
	if !root.Loaded {
		if !root.Loading {
			a.davLoad(root)
		}
		return
	}
	path := ""
	for _, part := range splitPrefix(s.Prefix) {
		parent := a.dav.Nodes[path]
		if parent == nil || !parent.Loaded {
			a.davPublish()
			return
		}
		next := path + part + "/"
		child := a.dav.Nodes[next]
		if child == nil { // the folder is gone
			a.davPublish()
			return
		}
		child.Expanded = true
		if !child.Loaded && !child.Loading {
			a.davLoad(child)
			a.davPublish()
			return
		}
		path = next
	}
	a.davPublish()
}

// davLoad loads the children of n once, unless it already has them or a load
// is on its way.
func (a *app) davLoad(n *davNode) {
	if n == nil || n.Loading || n.Loaded || a.dav.Bucket == "" {
		return
	}
	a.davFetch(n)
}

// davFetch asks the service for n's children. A node that is loaded stays
// visible while the refresh runs.
func (a *app) davFetch(n *davNode) {
	if n == nil || n.Loading {
		return
	}
	gen, path := a.dav.Gen, n.Path
	acct, bucket := a.dav.Acct, a.dav.Bucket
	n.Loading, n.Err = true, ""
	a.davPublish()
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	a.bg(func() func() {
		defer cancel()
		page, err := a.svc.List(ctx, core.Location{AccountID: acct, Bucket: bucket, Prefix: path}, core.ListOptions{})
		return func() {
			if gen != a.dav.Gen || a.dav.Nodes[n.Path] != n {
				return
			}
			n.Loading = false
			if err != nil {
				n.Err = humanError(err)
				n.Expanded = false
				a.davPublish()
				a.toast(n.Err)
				return
			}
			kids := make([]*davNode, 0, len(page.Entries))
			for _, e := range page.Entries {
				if !davImmediateFolder(e, path) {
					continue
				}
				child := a.dav.Nodes[e.Key]
				if child == nil {
					child = &davNode{Path: e.Key}
					a.dav.Nodes[e.Key] = child
				}
				child.Name, child.Depth = e.Name, n.Depth+1
				kids = append(kids, child)
			}
			slices.SortFunc(kids, func(x, y *davNode) int { return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)) })
			n.Children, n.Loaded = kids, true
			a.davPublish()
			a.davFollow(a.scopeSig.Peek())
		}
	})
}

// davReloadCurrent refreshes the open folder's children, so that a folder
// created, renamed or deleted in the browser shows in the tree too.
func (a *app) davReloadCurrent() {
	if !a.webdavAccount() {
		return
	}
	prefix := a.scopeSig.Peek().Prefix
	n := a.dav.Nodes[prefix]
	if n == nil || n.Loading || prefix != "" && !n.Expanded {
		return
	}
	a.davFetch(n)
}

// davToggle expands or folds a folder, loading its children when it opens the
// first time. A folder with no children does nothing.
func (a *app) davToggle(path string) {
	n := a.dav.Nodes[path]
	if n == nil || n.Loaded && len(n.Children) == 0 {
		return
	}
	n.Expanded = !n.Expanded
	if n.Expanded && !n.Loaded && !n.Loading {
		a.davLoad(n)
	}
	a.davPublish()
}

// davClick is a single click on a folder: expand or fold.
func (a *app) davClick(path string) {
	a.davToggle(path)
}

// davActivate opens a folder in the browser and shows it expanded in the tree.
func (a *app) davActivate(path string) {
	n := a.dav.Nodes[path]
	if n == nil {
		return
	}
	n.Expanded = true
	if !n.Loaded && !n.Loading {
		a.davLoad(n)
	}
	a.davPublish()
	a.openPrefix(path)
}

// davPublish flattens the visible folders and tells the sidebar whether a load
// is running.
func (a *app) davPublish() {
	rows := make([]davRow, 0, len(a.dav.Nodes))
	busy := false
	var walk func(*davNode)
	walk = func(n *davNode) {
		if n.Loading {
			busy = true
		}
		for _, child := range n.Children {
			rows = append(rows, davRow{
				Path: child.Path, Name: child.Name, Depth: child.Depth,
				Expanded: child.Expanded, Loaded: child.Loaded, Loading: child.Loading,
				HasChildren: len(child.Children) > 0, Err: child.Err,
			})
			if child.Expanded {
				walk(child)
			}
		}
	}
	if a.dav.Root != nil {
		walk(a.dav.Root)
	}
	if !slices.Equal(rows, a.davRowsSig.Peek()) {
		a.davRowsSig.Set(rows)
	}
	if a.davBusySig.Peek() != busy {
		a.davBusySig.Set(busy)
	}
}

// davImmediateFolder reports whether e is a folder directly below prefix.
func davImmediateFolder(e Entry, prefix string) bool {
	if !e.Folder || !strings.HasPrefix(e.Key, prefix) {
		return false
	}
	rest := strings.TrimPrefix(e.Key, prefix)
	return rest != "" && !strings.Contains(strings.TrimSuffix(rest, "/"), "/")
}
