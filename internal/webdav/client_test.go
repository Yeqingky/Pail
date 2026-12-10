package webdav

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DejavuMoe/Pail/internal/webdavtest"
)

func newTestClient(t *testing.T, srv *webdavtest.Server, base string) (*Client, string) {
	t.Helper()
	h := httptest.NewServer(srv.Handler())
	t.Cleanup(h.Close)
	c, err := New(Config{Endpoint: h.URL + base})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, h.URL
}

func TestListAndStat(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("a/b.txt", []byte("hello"))
	srv.SeedFile("a c.txt", []byte("space"))
	srv.SeedDir("empty")
	srv.SeedFile("π.txt", []byte("pi"))
	c, _ := newTestClient(t, srv, "")

	es, err := c.List(context.Background(), "a/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(es) != 1 || es[0].Path != "a/b.txt" || es[0].Name != "b.txt" || es[0].Collection || es[0].Size != 5 {
		t.Fatalf("list of a: %+v", es)
	}
	if es[0].Modified.IsZero() || es[0].ETag == "" {
		t.Fatalf("missing properties: %+v", es[0])
	}

	es, err = c.List(context.Background(), "")
	if err != nil {
		t.Fatalf("List root: %v", err)
	}
	if len(es) != 4 {
		t.Fatalf("root has %d entries: %+v", len(es), es)
	}
	for _, e := range es {
		switch e.Name {
		case "a", "empty", "a c.txt", "π.txt":
		default:
			t.Fatalf("unexpected root entry %q", e.Path)
		}
	}

	root, err := c.Stat(context.Background(), "")
	if err != nil || !root.Collection {
		t.Fatalf("root stat = %+v, %v", root, err)
	}
	f, err := c.Stat(context.Background(), "a c.txt")
	if err != nil || f.Size != 5 || f.Collection || f.Name != "a c.txt" {
		t.Fatalf("stat = %+v, %v", f, err)
	}
	if _, err := c.Stat(context.Background(), "missing"); !IsNotFound(err) {
		t.Fatalf("missing stat error = %v", err)
	}
}

func TestWalk(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("a/b/c.txt", []byte("c"))
	srv.SeedDir("a/empty")
	var got []string
	err := walkEntries(t, srv, "", func(e Entry) error {
		got = append(got, e.Path)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	want := []string{"a/", "a/b/", "a/b/c.txt", "a/empty/"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("walk = %v, want %v", got, want)
	}
}

func walkEntries(t *testing.T, srv *webdavtest.Server, path string, fn func(Entry) error) error {
	t.Helper()
	c, _ := newTestClient(t, srv, "")
	return c.Walk(context.Background(), path, fn)
}

func TestGetRangeAndCondition(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("f.bin", []byte("0123456789"))
	c, _ := newTestClient(t, srv, "")
	etag := srv.ETag("f.bin")

	resp, err := c.Get(context.Background(), "f.bin", etag, 0)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "0123456789" {
		t.Fatalf("body = %q", b)
	}

	resp, err = c.Get(context.Background(), "f.bin", etag, 4)
	if err != nil {
		t.Fatalf("ranged Get: %v", err)
	}
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "456789" {
		t.Fatalf("ranged body = %q", b)
	}

	if _, err := c.Get(context.Background(), "f.bin", `"stale"`, 0); !IsConflict(err) {
		t.Fatalf("stale If-Match = %v", err)
	}
}

func TestPutMkcolDelete(t *testing.T) {
	srv := webdavtest.New()
	c, _ := newTestClient(t, srv, "")
	ctx := context.Background()

	if err := c.EnsureDir(ctx, "x/y/z"); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	if !srv.Has("x/y/z") {
		t.Fatal("EnsureDir did not create the collection")
	}
	if err := c.Put(ctx, "x/y/z/f.txt", strings.NewReader("data"), 4, Headers{ContentType: "text/plain"}, "*", ""); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if data, ok := srv.FileData("x/y/z/f.txt"); !ok || string(data) != "data" {
		t.Fatalf("stored %q, %v", data, ok)
	}
	if err := c.Put(ctx, "x/y/z/f.txt", strings.NewReader("new"), 3, Headers{}, "", ""); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if data, _ := srv.FileData("x/y/z/f.txt"); string(data) != "new" {
		t.Fatalf("overwritten = %q", data)
	}
	if err := c.Delete(ctx, "x/y/z/f.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if srv.Has("x/y/z/f.txt") {
		t.Fatal("Delete left the file")
	}
	if err := c.Delete(ctx, "x/y/z/f.txt"); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
}

func TestPutCreateOnly(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("f.txt", []byte("old"))
	c, _ := newTestClient(t, srv, "")
	err := c.Put(context.Background(), "f.txt", strings.NewReader("new"), 3, Headers{}, "*", "")
	if !IsConflict(err) {
		t.Fatalf("If-None-Match on existing = %v", err)
	}
}

func TestCopyMove(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("d/a.txt", []byte("a"))
	srv.SeedFile("d/e/b.txt", []byte("b"))
	c, _ := newTestClient(t, srv, "")
	ctx := context.Background()

	if err := c.Copy(ctx, "d/a.txt", "missing/a.txt", false); !IsConflict(err) {
		t.Fatalf("copy to a missing parent = %v", err)
	}
	if err := c.EnsureDir(ctx, "copy"); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	if err := c.Copy(ctx, "d/", "copy/d", false); err != nil {
		t.Fatalf("copy collection: %v", err)
	}
	if !srv.Has("copy/d/a.txt") || !srv.Has("copy/d/e/b.txt") {
		t.Fatal("collection copy is incomplete")
	}
	if err := c.Move(ctx, "copy/d/a.txt", "copy/d/moved.txt", false); err != nil {
		t.Fatalf("move: %v", err)
	}
	if !srv.Has("copy/d/moved.txt") || srv.Has("copy/d/a.txt") {
		t.Fatal("move left the source")
	}
	if err := c.Move(ctx, "copy/d/moved.txt", "copy/d/e/b.txt", false); !IsConflict(err) {
		t.Fatalf("move onto an existing target = %v", err)
	}
}

func TestMTimeProperty(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("f.txt", []byte("x"))
	c, _ := newTestClient(t, srv, "")
	want := time.Date(2024, 3, 2, 1, 2, 3, 4, time.UTC)
	if err := c.SetNotes(context.Background(), "f.txt", want, ""); err != nil {
		t.Fatalf("SetMTime: %v", err)
	}
	e, err := c.Stat(context.Background(), "f.txt")
	if err != nil || e.MTime != want.Format(time.RFC3339Nano) {
		t.Fatalf("mtime = %q, %v (want %q)", e.MTime, err, want.Format(time.RFC3339Nano))
	}
}

func TestNoProps(t *testing.T) {
	srv := webdavtest.New()
	srv.NoProps = true
	srv.SeedFile("f.txt", []byte("x"))
	c, _ := newTestClient(t, srv, "")
	if err := c.SetNotes(context.Background(), "f.txt", time.Now(), ""); err == nil {
		t.Fatal("SetMTime succeeded on a server without PROPPATCH")
	}
}

func TestAuthentication(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("f.txt", []byte("x"))
	srv.Username, srv.Password = "alice", "secret"
	h := httptest.NewServer(srv.Handler())
	t.Cleanup(h.Close)

	c, err := New(Config{Endpoint: h.URL, Username: "alice", Password: "secret"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.List(context.Background(), ""); err != nil {
		t.Fatalf("List with credentials: %v", err)
	}

	c, _ = New(Config{Endpoint: h.URL})
	_, err = c.List(context.Background(), "")
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized {
		t.Fatalf("anonymous list = %v", err)
	}
}

func TestBasePath(t *testing.T) {
	srv := webdavtest.New()
	srv.Base = "/dav/files/alice"
	srv.SeedFile("a.txt", []byte("x"))
	h := httptest.NewServer(srv.Handler())
	t.Cleanup(h.Close)
	c, err := New(Config{Endpoint: h.URL + "/dav/files/alice/"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	es, err := c.List(context.Background(), "")
	if err != nil || len(es) != 1 || es[0].Path != "a.txt" {
		t.Fatalf("list = %+v, %v", es, err)
	}
	if u := c.URL("a b.txt"); u != h.URL+"/dav/files/alice/a%20b.txt" {
		t.Fatalf("URL = %q", u)
	}
}

func TestPathValidation(t *testing.T) {
	c, _ := New(Config{Endpoint: "https://example.com/dav"})
	for _, p := range []string{"../x", "a//b", "/../x", "a/./b", "a\x00b"} {
		if _, err := c.Stat(context.Background(), p); err == nil {
			t.Fatalf("%q accepted", p)
		}
	}
	if u := c.URL("a/b c"); !strings.HasSuffix(u, "/dav/a/b%20c") {
		t.Fatalf("URL = %q", u)
	}
}

func TestProxyValidation(t *testing.T) {
	_, err := New(Config{Endpoint: "https://example.com", ProxyURL: "ftp://127.0.0.1:21"})
	if err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("proxy error = %v", err)
	}
}

func TestStatusHelpers(t *testing.T) {
	for _, err := range []error{
		&StatusError{Status: 404},
		&StatusError{Status: 410},
	} {
		if !IsNotFound(err) {
			t.Fatalf("%d not treated as not found", err.(*StatusError).Status)
		}
	}
	if _, ok := Status(errors.New("x")); ok {
		t.Fatal("plain error has a status")
	}
}

func TestPercentDecodedNames(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("a b/π file.txt", []byte("x"))
	c, _ := newTestClient(t, srv, "")
	es, err := c.List(context.Background(), "a b/")
	if err != nil || len(es) != 1 {
		t.Fatalf("list = %+v, %v", es, err)
	}
	if es[0].Path != "a b/π file.txt" {
		t.Fatalf("path = %q", es[0].Path)
	}
}
