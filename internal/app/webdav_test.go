package app

import (
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DejavuMoe/Pail/internal/rules"
	"github.com/DejavuMoe/Pail/internal/webdavtest"
)

func davAccount(t *testing.T, s *Service, srv *webdavtest.Server, base string) Account {
	t.Helper()
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	ac, err := s.SaveAccount(Account{
		Name: "dav", Provider: ProviderWebDAV, Endpoint: hs.URL + base,
		Credentials: CredStatic, AccessKeyID: "alice",
	}, &Secrets{SecretAccessKey: "secret"})
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	return ac
}

func davLoc(ac Account, bucket, prefix string) Location {
	return Location{AccountID: ac.ID, Bucket: bucket, Prefix: prefix}
}

func TestWebDAVBrowse(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("docs/a.txt", []byte("hello"))
	srv.SeedFile("docs/sub/b.txt", []byte("world!"))
	srv.SeedDir("empty")
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	ctx := testCtx(t)

	bs, err := s.Buckets(ctx, ac.ID)
	if err != nil || len(bs) != 1 || bs[0].Name == "" {
		t.Fatalf("Buckets = %+v, %v", bs, err)
	}
	bucket := bs[0].Name

	page, err := s.List(ctx, davLoc(ac, bucket, ""), ListOptions{})
	if err != nil {
		t.Fatalf("List root: %v", err)
	}
	names := map[string]bool{}
	for _, e := range page.Entries {
		names[e.Name+"/"+map[bool]string{true: "folder", false: "file"}[e.Folder]] = true
	}
	if !names["docs/folder"] || !names["empty/folder"] {
		t.Fatalf("root entries: %+v", page.Entries)
	}

	page, err = s.List(ctx, davLoc(ac, bucket, "docs/"), ListOptions{})
	if err != nil || len(page.Entries) != 2 {
		t.Fatalf("docs entries = %+v, %v", page.Entries, err)
	}
	var a Entry
	for _, e := range page.Entries {
		if e.Name == "a.txt" {
			a = e
		}
	}
	if a.Key != "docs/a.txt" || a.Size != 5 || a.Folder {
		t.Fatalf("a.txt = %+v", a)
	}

	page, err = s.List(ctx, davLoc(ac, bucket, ""), ListOptions{Flat: true})
	if err != nil {
		t.Fatalf("flat list: %v", err)
	}
	seen := map[string]bool{}
	for _, e := range page.Entries {
		seen[e.Key] = true
	}
	for _, k := range []string{"docs/", "docs/sub/", "docs/a.txt", "docs/sub/b.txt", "empty/"} {
		if !seen[k] {
			t.Fatalf("flat list misses %q: %+v", k, page.Entries)
		}
	}

	info, err := s.Head(ctx, davLoc(ac, bucket, ""), "docs/a.txt", "")
	if err != nil || info.Size != 5 || info.ContentType == "" || !IsKind(info.TagsErr, ErrUnsupported) {
		t.Fatalf("Head = %+v, %v", info, err)
	}
	r, size, err := s.OpenObject(ctx, davLoc(ac, bucket, ""), "docs/a.txt", "")
	if err != nil {
		t.Fatalf("OpenObject: %v", err)
	}
	defer r.Close()
	b, _ := os.ReadFile("/dev/null")
	_ = b
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "hello" || int64(len(got)) != size {
		t.Fatalf("content = %q, size %d", got, size)
	}

	if u := s.PublicURL(davLoc(ac, bucket, ""), "docs/a.txt"); !strings.HasSuffix(u, "/docs/a.txt") {
		t.Fatalf("PublicURL = %q", u)
	}
	if err := s.CreateFolder(ctx, davLoc(ac, bucket, "docs/"), "new"); err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	if !srv.Has("docs/new") {
		t.Fatal("CreateFolder did not create the collection")
	}
}

func TestWebDAVDownload(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("docs/a.txt", []byte("hello"))
	srv.SeedFile("docs/sub/b.txt", []byte("world!"))
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	bucket := "127.0.0.1"
	dest := t.TempDir()

	group, err := s.Download(DownloadRequest{
		Source: davLoc(ac, bucket, ""), Keys: []string{"docs/"}, DestDir: dest,
	})
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	tasks := trWaitGroup(t, s, group)
	trExpect(t, tasks, StatusSucceeded)
	if got := trRead(t, filepath.Join(dest, "docs", "a.txt")); got != "hello" {
		t.Fatalf("a.txt = %q", got)
	}
	if got := trRead(t, filepath.Join(dest, "docs", "sub", "b.txt")); got != "world!" {
		t.Fatalf("b.txt = %q", got)
	}

	more := t.TempDir()
	group, err = s.Download(DownloadRequest{
		Source: davLoc(ac, bucket, ""), WholeBucket: true, DestDir: more,
	})
	if err != nil {
		t.Fatalf("whole download: %v", err)
	}
	trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
	if got := trRead(t, filepath.Join(more, "docs", "a.txt")); got != "hello" {
		t.Fatalf("whole a.txt = %q", got)
	}
}

func TestWebDAVUploadAndOps(t *testing.T) {
	srv := webdavtest.New()
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	ctx := testCtx(t)
	bucket := "127.0.0.1"

	local := t.TempDir()
	src := filepath.Join(local, "note.txt")
	if err := os.WriteFile(src, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	group, err := s.Upload(UploadRequest{Dest: davLoc(ac, bucket, "in/"), Paths: []string{src}})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
	if data, ok := srv.FileData("in/note.txt"); !ok || string(data) != "content" {
		t.Fatalf("uploaded %q, %v", data, ok)
	}

	emptyDir := filepath.Join(local, "emptydir")
	if err := os.Mkdir(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	group, err = s.Upload(UploadRequest{Dest: davLoc(ac, bucket, "in/"), Paths: []string{emptyDir}})
	if err != nil {
		t.Fatalf("folder upload: %v", err)
	}
	trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
	if !srv.Has("in/emptydir") {
		t.Fatal("empty folder was not created")
	}

	group, err = s.Rename(ctx, davLoc(ac, bucket, ""), "in/note.txt", "renamed.txt")
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}
	davWaitTask(t, s, group)
	if !srv.Has("in/renamed.txt") || srv.Has("in/note.txt") {
		t.Fatal("rename did not move the file")
	}

	group, err = s.Copy(Selection{Location: davLoc(ac, bucket, "in/"), Keys: []string{"in/renamed.txt"}},
		davLoc(ac, bucket, "out/"), CopyOptions{Conflict: ConflictSkip})
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	davWaitTask(t, s, group)
	if data, ok := srv.FileData("out/renamed.txt"); !ok || string(data) != "content" {
		t.Fatalf("copied %q, %v", data, ok)
	}

	group, err = s.Copy(Selection{Location: davLoc(ac, bucket, ""), Keys: []string{"in/"}},
		davLoc(ac, bucket, "archived/"), CopyOptions{Move: true})
	if err != nil {
		t.Fatalf("Move: %v", err)
	}
	davWaitTask(t, s, group)
	if !srv.Has("archived/in/renamed.txt") || srv.Has("in/renamed.txt") {
		t.Fatal("move did not relocate the folder")
	}

	group, err = s.Delete(Selection{Location: davLoc(ac, bucket, ""), Keys: []string{"archived/"}})
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	davWaitTask(t, s, group)
	if srv.Has("archived/in/renamed.txt") || srv.Has("archived") {
		t.Fatal("delete left the tree")
	}

	group, err = s.EmptyBucket(ac.ID, bucket, false)
	if err != nil {
		t.Fatalf("EmptyBucket: %v", err)
	}
	davWaitTask(t, s, group)
	if data, ok := srv.FileData("out/renamed.txt"); ok || data != nil {
		t.Fatal("EmptyBucket left an object")
	}
}

func TestWebDAVConflictPolicies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		policy  ConflictPolicy
		wantKey string
		want    string
	}{
		{"skip", ConflictSkip, "in/note.txt", "old!"},
		{"overwrite", ConflictOverwrite, "in/note.txt", "content"},
		{"rename", ConflictRename, "in/note (1).txt", "content"},
		{"different_size", ConflictDifferentSize, "in/note.txt", "content"},
		{"newer", ConflictNewer, "in/note.txt", "content"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := webdavtest.New()
			srv.SeedFile("in/note.txt", []byte("old!"))
			srv.SeedDir("in")
			if tc.policy == ConflictNewer {
				srv.SetMTime("in/note.txt", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
			}
			s := newTestService(t, nil)
			ac := davAccount(t, s, srv, "")
			bucket := "127.0.0.1"
			local := t.TempDir()
			src := filepath.Join(local, "note.txt")
			if err := os.WriteFile(src, []byte("content"), 0o644); err != nil {
				t.Fatal(err)
			}
			group, err := s.Upload(UploadRequest{Dest: davLoc(ac, bucket, "in/"), Paths: []string{src}, Conflict: tc.policy})
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}
			trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
			data, ok := srv.FileData(tc.wantKey)
			if !ok {
				if tc.policy == ConflictSkip {
					data, _ = srv.FileData("in/note.txt")
					ok = true
				}
			}
			if !ok || string(data) != tc.want {
				t.Fatalf("%s = %q, %v; want %q", tc.wantKey, data, ok, tc.want)
			}
			if tc.policy == ConflictRename {
				if d, _ := srv.FileData("in/note.txt"); string(d) != "old!" {
					t.Fatalf("rename replaced the original: %q", d)
				}
			}
		})
	}
}

func TestWebDAVUnsupportedOperations(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("a.txt", []byte("x"))
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	ctx := testCtx(t)
	bucket := "127.0.0.1"

	if _, err := s.PresignURL(ctx, davLoc(ac, bucket, ""), "a.txt", "", "GET", time.Minute); !IsKind(err, ErrUnsupported) {
		t.Fatalf("PresignURL = %v", err)
	}
	if _, err := s.ACL(ctx, davLoc(ac, bucket, ""), ObjectRef{Key: "a.txt"}); !IsKind(err, ErrUnsupported) {
		t.Fatalf("ACL = %v", err)
	}
	if _, err := s.ListVersions(ctx, davLoc(ac, bucket, ""), "", ""); !IsKind(err, ErrUnsupported) {
		t.Fatalf("ListVersions = %v", err)
	}
	if err := s.CreateBucket(ctx, ac.ID, "new-bucket", "", false); !IsKind(err, ErrUnsupported) {
		t.Fatalf("CreateBucket = %v", err)
	}
	if _, err := s.FolderSize(ctx, davLoc(ac, bucket, ""), nil); !IsKind(err, ErrUnsupported) {
		t.Fatalf("FolderSize = %v", err)
	}
	if _, err := s.PreviewSync(ctx, SyncJob{Remote: davLoc(ac, bucket, "")}); !IsKind(err, ErrUnsupported) {
		t.Fatalf("PreviewSync = %v", err)
	}
}

func TestWebDAVAccountValidation(t *testing.T) {
	base := Account{Name: "dav", Provider: ProviderWebDAV, Endpoint: "https://dav.example.com/files/alice",
		Credentials: CredStatic, AccessKeyID: "alice"}
	a, err := ValidateAccount(base)
	if err != nil {
		t.Fatalf("ValidateAccount: %v", err)
	}
	if a.Region != "" || a.PathStyle || a.ChecksumMode != "auto" {
		t.Fatalf("WebDAV account kept S3 fields: %+v", a)
	}
	for _, bad := range []func(*Account){
		func(a *Account) { a.Endpoint = "" },
		func(a *Account) { a.AccessKeyID = "" },
		func(a *Account) { a.AccessKeyID = "a:b" },
		func(a *Account) { a.Credentials = CredProfile; a.Profile = "x" },
		func(a *Account) { a.Credentials = CredDefault },
	} {
		x := base
		bad(&x)
		if _, err := ValidateAccount(x); err == nil {
			t.Fatalf("%+v was accepted", x)
		}
	}
	x := base
	x.Credentials = CredAnonymous
	x.AccessKeyID = ""
	if _, err := ValidateAccount(x); err != nil {
		t.Fatalf("anonymous: %v", err)
	}
}

func TestWebDAVEndpointPath(t *testing.T) {
	srv := webdavtest.New()
	srv.Base = "/remote.php/dav/files/alice"
	srv.SeedFile("a.txt", []byte("x"))
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "/remote.php/dav/files/alice")
	if root, err := webdavRoot(ac); err != nil || root != "alice" {
		t.Fatalf("root = %q, %v", root, err)
	}
	bs, err := s.Buckets(testCtx(t), ac.ID)
	if err != nil || len(bs) != 1 || bs[0].Name != "alice" {
		t.Fatalf("Buckets = %+v, %v", bs, err)
	}
	page, err := s.List(testCtx(t), davLoc(ac, "alice", ""), ListOptions{})
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Key != "a.txt" {
		t.Fatalf("List = %+v, %v", page.Entries, err)
	}
}

func davWaitTask(t *testing.T, s *Service, id string) {
	t.Helper()
	tk, err := s.waitTask(testCtx(t), id)
	if err != nil {
		t.Fatalf("wait %s: %v", id, err)
	}
	if tk.Status != StatusSucceeded {
		t.Fatalf("task %s %q is %s (%s)", tk.ID, tk.Title, tk.Status, tk.Err)
	}
}

func TestWebDAVAuthenticationFailure(t *testing.T) {
	srv := webdavtest.New()
	srv.Username, srv.Password = "alice", "secret"
	s := newTestService(t, nil)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	ac, err := s.SaveAccount(Account{Name: "dav", Provider: ProviderWebDAV, Endpoint: hs.URL,
		Credentials: CredStatic, AccessKeyID: "alice"}, &Secrets{SecretAccessKey: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Buckets(testCtx(t), ac.ID); !IsKind(err, ErrAccessDenied) {
		t.Fatalf("Buckets with a wrong password = %v", err)
	}
}

func TestWebDAVSetupLink(t *testing.T) {
	l := SetupLinkFrom(Account{Name: "dav", Provider: ProviderWebDAV, Endpoint: "https://dav.example.com/files/alice",
		Credentials: CredStatic, Region: "us-east-1", PathStyle: true})
	l.AccessKeyID, l.SecretAccessKey = "alice", "secret"
	raw := l.URL()
	got, err := ParseSetupLink(raw)
	if err != nil {
		t.Fatalf("ParseSetupLink: %v", err)
	}
	if got.Provider != ProviderWebDAV || got.Endpoint != "https://dav.example.com/files/alice" ||
		got.Credentials != CredStatic || got.AccessKeyID != "alice" || got.SecretAccessKey != "secret" || got.PathStyle {
		t.Fatalf("link parsed as %+v", got)
	}
}

func TestWebDAVRenameFolderAndCopyRename(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("docs/a.txt", []byte("a"))
	srv.SeedFile("dst/a.txt", []byte("old"))
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	bucket := "127.0.0.1"
	ctx := testCtx(t)

	group, err := s.Rename(ctx, davLoc(ac, bucket, ""), "docs/", "renamed")
	if err != nil {
		t.Fatalf("folder Rename: %v", err)
	}
	davWaitTask(t, s, group)
	if !srv.Has("renamed/a.txt") || srv.Has("docs/a.txt") {
		t.Fatal("folder rename did not move the tree")
	}

	group, err = s.Copy(Selection{Location: davLoc(ac, bucket, "renamed/"), Keys: []string{"renamed/a.txt"}},
		davLoc(ac, bucket, "dst/"), CopyOptions{Conflict: ConflictRename})
	if err != nil {
		t.Fatalf("Copy rename: %v", err)
	}
	davWaitTask(t, s, group)
	if data, ok := srv.FileData("dst/a (1).txt"); !ok || string(data) != "a" {
		t.Fatalf("renamed copy = %q, %v", data, ok)
	}
	if data, _ := srv.FileData("dst/a.txt"); string(data) != "old" {
		t.Fatalf("copy overwrote the target: %q", data)
	}
}

func TestWebDAVAnonymous(t *testing.T) {
	srv := webdavtest.New()
	srv.SeedFile("a.txt", []byte("x"))
	s := newTestService(t, nil)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	cast := Account{Name: "anon", Provider: ProviderWebDAV, Endpoint: hs.URL, Credentials: CredAnonymous}
	if err := s.TestAccount(testCtx(t), cast, nil); err != nil {
		t.Fatalf("TestAccount: %v", err)
	}
	ac, err := s.SaveAccount(cast, nil)
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	bs, err := s.Buckets(testCtx(t), ac.ID)
	if err != nil || len(bs) != 1 {
		t.Fatalf("Buckets = %+v, %v", bs, err)
	}
	page, err := s.List(testCtx(t), davLoc(ac, bs[0].Name, ""), ListOptions{})
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Key != "a.txt" {
		t.Fatalf("List = %+v, %v", page, err)
	}
}

func TestWebDAVUploadRulePropertiesRefused(t *testing.T) {
	srv := webdavtest.New()
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	local := t.TempDir()
	src := filepath.Join(local, "a.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveUploadRules([]rules.UploadRule{{Name: "meta", BucketPattern: "*", KeyPattern: "*", Metadata: map[string]string{"k": "v"}}}); err != nil {
		t.Fatalf("SaveUploadRules: %v", err)
	}
	group, err := s.Upload(UploadRequest{Dest: davLoc(ac, "127.0.0.1", ""), Paths: []string{src}})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	tasks := trWaitGroup(t, s, group)
	for _, tk := range tasks {
		if tk.Kind == KindUpload && tk.Status == StatusSucceeded {
			t.Fatal("an upload with metadata rules succeeded on WebDAV")
		}
	}
	if srv.Has("a.txt") {
		t.Fatal("the refused upload wrote the file")
	}
}

func TestWebDAVUploadCompressionRoundTrip(t *testing.T) {
	srv := webdavtest.New()
	s := newTestService(t, nil)
	ac := davAccount(t, s, srv, "")
	bucket := "127.0.0.1"
	if err := s.SaveUploadRules([]rules.UploadRule{{Name: "gzip",
		Compression: &rules.Compression{Method: "gzip", Level: 6}}}); err != nil {
		t.Fatalf("SaveUploadRules: %v", err)
	}
	local := t.TempDir()
	src := filepath.Join(local, "a.txt")
	if err := os.WriteFile(src, []byte(strings.Repeat("hello ", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	group, err := s.Upload(UploadRequest{Dest: davLoc(ac, bucket, ""), Paths: []string{src}})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
	raw, _ := srv.FileData("a.txt")
	if len(raw) >= 500 {
		t.Fatalf("the gzip artifact has %d bytes; compression did not run", len(raw))
	}

	dest := t.TempDir()
	group, err = s.Download(DownloadRequest{Source: davLoc(ac, bucket, ""), Keys: []string{"a.txt"},
		DestDir: dest, Decode: DecodeAuto})
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	trExpect(t, trWaitGroup(t, s, group), StatusSucceeded)
	if got := trRead(t, filepath.Join(dest, "a.txt")); got != strings.Repeat("hello ", 100) {
		t.Fatalf("decoded content = %q", got)
	}
}
