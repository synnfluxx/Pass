package api_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pass-sync/internal/api"
	"pass-sync/internal/store"
)

type testEnv struct {
	store  *store.Store
	srv    *httptest.Server
	logs   *bytes.Buffer
	client *http.Client
}

func newTestEnv(t *testing.T, cfgMut func(*api.Config)) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var logBuf bytes.Buffer
	cfg := api.Config{
		Logger:        slog.New(slog.NewJSONHandler(&logBuf, nil)),
		TrustProxy:    true,
		RatePerMinute: 600,
		RateBurst:     100,
		AuthFailRPM:   60,
		AuthFailBurst: 20,
	}
	if cfgMut != nil {
		cfgMut(&cfg)
	}

	h := api.NewServer(st, cfg)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	return &testEnv{
		store:  st,
		srv:    srv,
		logs:   &logBuf,
		client: srv.Client(),
	}
}

func (e *testEnv) addDevice(t *testing.T, name string) (store.Device, string) {
	t.Helper()
	dev, tok, err := e.store.AddDevice(context.Background(), name)
	if err != nil {
		t.Fatalf("add device %q: %v", name, err)
	}
	return dev, tok
}

func (e *testEnv) doReq(t *testing.T, method, path, token string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read resp: %v", err)
	}
	return resp, data
}

func TestVaultLifecyclePreconditionsAndEpochs(t *testing.T) {
	env := newTestEnv(t, nil)
	_, tok := env.addDevice(t, "Mac")

	// Empty server -> 404
	resp, _ := env.doReq(t, http.MethodGet, "/v1/vault", tok, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}

	// PUT without If-Match / If-None-Match -> 428
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("blob-1"), map[string]string{
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("expected 428, got %d", resp.StatusCode)
	}

	// PUT with If-Match on empty server -> 412
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("blob-1"), map[string]string{
		"If-Match":         `"v1-deadbeef"`,
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on empty If-Match, got %d", resp.StatusCode)
	}

	// Initial upload with If-None-Match: * -> 200
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("PASS-encrypted-v1"), map[string]string{
		"If-None-Match":    "*",
		api.HeaderKeyEpoch: "1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initial upload, got %d", resp.StatusCode)
	}
	etag1 := resp.Header.Get("ETag")
	if etag1 == "" || resp.Header.Get(api.HeaderKeyEpoch) != "1" {
		t.Fatalf("missing ETag/X-Key-Epoch headers: etag=%q epoch=%q", etag1, resp.Header.Get(api.HeaderKeyEpoch))
	}

	// Second If-None-Match: * must fail with 412 and return current ETag
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("PASS-other"), map[string]string{
		"If-None-Match":    "*",
		api.HeaderKeyEpoch: "1",
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on second If-None-Match: *, got %d", resp.StatusCode)
	}
	if resp.Header.Get("ETag") != etag1 {
		t.Fatalf("expected current ETag %q on 412, got %q", etag1, resp.Header.Get("ETag"))
	}

	// GET returns exact blob + ETag + X-Key-Epoch
	resp, body := env.doReq(t, http.MethodGet, "/v1/vault", tok, nil, nil)
	if resp.StatusCode != http.StatusOK || string(body) != "PASS-encrypted-v1" {
		t.Fatalf("unexpected GET response: %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("ETag") != etag1 || resp.Header.Get(api.HeaderKeyEpoch) != "1" {
		t.Fatalf("GET headers mismatch")
	}

	// Conditional GET with matching If-None-Match -> 304 Not Modified
	resp, body = env.doReq(t, http.MethodGet, "/v1/vault", tok, nil, map[string]string{
		"If-None-Match": etag1,
	})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("expected 304 empty body, got %d len=%d", resp.StatusCode, len(body))
	}

	// PUT with older X-Key-Epoch (0 < 1) -> 409 Conflict
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("stale-key-blob"), map[string]string{
		"If-Match":         etag1,
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on lower key epoch, got %d", resp.StatusCode)
	}
	if resp.Header.Get(api.HeaderKeyEpoch) != "1" {
		t.Fatalf("expected server epoch header 1 on 409, got %q", resp.Header.Get(api.HeaderKeyEpoch))
	}

	// PUT with wrong If-Match -> 412
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("blob-2"), map[string]string{
		"If-Match":         `"wrong-etag"`,
		api.HeaderKeyEpoch: "1",
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale ETag, got %d", resp.StatusCode)
	}

	// Valid update -> 200 with new ETag and bumped epoch
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("PASS-encrypted-v2"), map[string]string{
		"If-Match":         etag1,
		api.HeaderKeyEpoch: "2",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on update, got %d", resp.StatusCode)
	}
	etag2 := resp.Header.Get("ETag")
	if etag2 == "" || etag2 == etag1 || resp.Header.Get(api.HeaderKeyEpoch) != "2" {
		t.Fatalf("unexpected updated headers: etag=%q epoch=%q", etag2, resp.Header.Get(api.HeaderKeyEpoch))
	}

	// Verify logs never contain raw Bearer token or vault payload
	logText := env.logs.String()
	if strings.Contains(logText, tok) {
		t.Fatalf("raw bearer token leaked into logs")
	}
	if strings.Contains(logText, "PASS-encrypted-v1") || strings.Contains(logText, "PASS-encrypted-v2") {
		t.Fatalf("vault body leaked into logs")
	}
}

func TestConcurrentWritesAtomic412AndRetry(t *testing.T) {
	env := newTestEnv(t, nil)
	_, tokA := env.addDevice(t, "Mac")
	_, tokB := env.addDevice(t, "Android")

	resp, _ := env.doReq(t, http.MethodPut, "/v1/vault", tokA, []byte("v1"), map[string]string{
		"If-None-Match":    "*",
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed put failed: %d", resp.StatusCode)
	}
	etag1 := resp.Header.Get("ETag")

	// Two clients concurrently PUT against the same ETag: exactly one must win (200), one must get 412.
	var wg sync.WaitGroup
	results := make([]int, 2)
	etags := make([]string, 2)
	tokens := []string{tokA, tokB}

	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			r, _ := env.doReq(t, http.MethodPut, "/v1/vault", tokens[idx], []byte(fmt.Sprintf("client-%d", idx)), map[string]string{
				"If-Match":         etag1,
				api.HeaderKeyEpoch: "0",
			})
			results[idx] = r.StatusCode
			etags[idx] = r.Header.Get("ETag")
		}(i)
	}
	close(start)
	wg.Wait()

	okCount, conflictCount := 0, 0
	var winnerETag string
	var loserIdx int
	for i, code := range results {
		switch code {
		case http.StatusOK:
			okCount++
			winnerETag = etags[i]
		case http.StatusPreconditionFailed:
			conflictCount++
			loserIdx = i
		default:
			t.Fatalf("unexpected concurrent status: %d", code)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("expected exactly one 200 and one 412, got %v", results)
	}

	// Loser fetches latest and retries with winner's ETag -> succeeds with 200.
	resp, _ = env.doReq(t, http.MethodGet, "/v1/vault", tokens[loserIdx], nil, nil)
	if resp.Header.Get("ETag") != winnerETag {
		t.Fatalf("expected winner ETag %q, got %q", winnerETag, resp.Header.Get("ETag"))
	}
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tokens[loserIdx], []byte("merged-blob"), map[string]string{
		"If-Match":         winnerETag,
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry after 412 failed: %d", resp.StatusCode)
	}
}

func TestVersionRetention30AndRollbackAndBackup(t *testing.T) {
	env := newTestEnv(t, nil)
	_, tok := env.addDevice(t, "Mac")

	var etag string
	for i := 1; i <= 35; i++ {
		hdr := map[string]string{api.HeaderKeyEpoch: "0"}
		if i == 1 {
			hdr["If-None-Match"] = "*"
		} else {
			hdr["If-Match"] = etag
		}
		resp, _ := env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte(fmt.Sprintf("payload-%02d", i)), hdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("put %d failed: %d", i, resp.StatusCode)
		}
		etag = resp.Header.Get("ETag")
	}

	versions, cur, err := env.store.ListVaultVersions(context.Background())
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) != store.MaxVersionsToKeep {
		t.Fatalf("expected %d retained versions, got %d", store.MaxVersionsToKeep, len(versions))
	}
	if cur != 35 || versions[0].Version != 35 || versions[len(versions)-1].Version != 6 {
		t.Fatalf("unexpected version range: cur=%d first=%d last=%d", cur, versions[0].Version, versions[len(versions)-1].Version)
	}

	// Rollback to version 20 creates new head version 36 with payload-20 and a new ETag
	rolled, err := env.store.RollbackToVersion(context.Background(), 20)
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if rolled.Version != 36 || rolled.ETag == etag {
		t.Fatalf("unexpected rollback record: %+v", rolled)
	}

	resp, body := env.doReq(t, http.MethodGet, "/v1/vault", tok, nil, nil)
	if resp.StatusCode != http.StatusOK || string(body) != "payload-20" {
		t.Fatalf("expected payload-20 after rollback, got %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("ETag") != rolled.ETag {
		t.Fatalf("expected rolled ETag %q, got %q", rolled.ETag, resp.Header.Get("ETag"))
	}

	// Online backup produces an intact readable SQLite copy
	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := env.store.Backup(context.Background(), backupPath); err != nil {
		t.Fatalf("backup: %v", err)
	}
	bStore, err := store.Open(backupPath)
	if err != nil {
		t.Fatalf("open backup db: %v", err)
	}
	defer func() { _ = bStore.Close() }()
	rec, err := bStore.GetCurrentVault(context.Background())
	if err != nil || string(rec.Blob) != "payload-20" {
		t.Fatalf("backup content mismatch: err=%v blob=%q", err, string(rec.Blob))
	}
}

func TestRevokedTokenBodyLimitInterruptedPutAndRateLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *api.Config) {
		cfg.RatePerMinute = 60
		cfg.RateBurst = 5
		cfg.AuthFailRPM = 60
		cfg.AuthFailBurst = 5
	})
	dev, tok := env.addDevice(t, "Phone")

	// Seed v1
	resp, _ := env.doReq(t, http.MethodPut, "/v1/vault", tok, []byte("good-v1"), map[string]string{
		"If-None-Match":    "*",
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed failed: %d", resp.StatusCode)
	}
	etag1 := resp.Header.Get("ETag")

	// Oversized payload (> 16 MiB) -> 413
	oversized := bytes.Repeat([]byte("A"), store.MaxVaultBytes+1)
	resp, _ = env.doReq(t, http.MethodPut, "/v1/vault", tok, oversized, map[string]string{
		"If-Match":         etag1,
		api.HeaderKeyEpoch: "0",
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", resp.StatusCode)
	}

	// Interrupted PUT (body reader errors midway) leaves stored vault intact
	brokenReader := &failingReader{prefix: []byte("partial-"), failErr: io.ErrUnexpectedEOF}
	req, err := http.NewRequest(http.MethodPut, env.srv.URL+"/v1/vault", brokenReader)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("If-Match", etag1)
	req.Header.Set(api.HeaderKeyEpoch, "0")
	_, _ = env.client.Do(req)

	// Verify stored vault is untouched
	rec, err := env.store.GetCurrentVault(context.Background())
	if err != nil || string(rec.Blob) != "good-v1" || rec.ETag != etag1 {
		t.Fatalf("interrupted PUT corrupted stored vault: err=%v rec=%+v", err, rec)
	}

	// Revoke device -> immediately 401
	if _, err := env.store.RevokeDevice(context.Background(), dev.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	resp, _ = env.doReq(t, http.MethodGet, "/v1/vault", tok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", resp.StatusCode)
	}

	// Exceeding rate limit -> 429
	got429 := false
	for i := 0; i < 10; i++ {
		resp, _ = env.doReq(t, http.MethodGet, "/v1/vault", "invalid-token", nil, nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected 429 rate limit response")
	}
}

type failingReader struct {
	prefix  []byte
	sent    bool
	failErr error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.failErr
}
