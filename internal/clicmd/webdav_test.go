package clicmd

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DejavuMoe/Pail/internal/webdavtest"
)

func TestWebDAVAccountAddAndList(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("docs/a.txt", []byte("x"))
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	h := newHarness(t)

	h.want(h.run("account", "add", "dav", "--provider", "webdav", "--endpoint", hs.URL,
		"--credentials", "anonymous", "--no-test"), 0)
	h.want(h.run("buckets", "--account", "dav"), 0)
	r := h.want(h.run("ls", "s3://127.0.0.1/docs/", "--account", "dav"), 0)
	if !strings.Contains(r.out, "a.txt") {
		t.Fatalf("ls output:\n%s", r.out)
	}
}
