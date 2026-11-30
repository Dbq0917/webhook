package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/adnanh/webhook/internal/hook"
	"github.com/gorilla/mux"
)

// bodyLimitGuard serializes tests that mutate the global -max-body-size flag
// and restores its value once the test finishes.
var bodyLimitGuard sync.Mutex

func withMaxBodySize(t *testing.T, limit int64) {
	t.Helper()
	bodyLimitGuard.Lock()
	t.Cleanup(func() {
		bodyLimitGuard.Unlock()
	})

	previous := *maxBodySize
	*maxBodySize = limit
	t.Cleanup(func() {
		*maxBodySize = previous
	})
}

func newTestHandler(t *testing.T, hooks ...hook.Hook) http.Handler {
	t.Helper()

	loadedHooksFromFiles = make(map[string]hook.Hooks)
	loadedHooksFromFiles["test"] = hook.Hooks(hooks)
	t.Cleanup(func() {
		loadedHooksFromFiles = make(map[string]hook.Hooks)
	})

	router := mux.NewRouter()
	router.HandleFunc("/hooks/{id:.*}", hookHandler)
	return router
}

func noCommandHook(id string) hook.Hook {
	return hook.Hook{
		ID:              id,
		ResponseMessage: "ok",
		TriggerRule: &hook.Rules{
			Match: &hook.MatchRule{
				Type:  hook.MatchValue,
				Value: "no-such-value",
				Parameter: hook.Argument{
					Source: "header",
					Name:   "X-Nonexistent",
				},
			},
		},
	}
}

func doRequest(t *testing.T, handler http.Handler, method, target string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, target, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRequestBodyTooLargeJSON(t *testing.T) {
	withMaxBodySize(t, 32)
	handler := newTestHandler(t, noCommandHook("large-json"))

	// Declared Content-Length above the limit: rejected before any read.
	rec := doRequest(t, handler, http.MethodPost, "/hooks/large-json",
		strings.NewReader(`{"data":"`+strings.Repeat("a", 100)+`"}`),
		"application/json")

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected status 413 for declared oversized body, got %d: %q", rec.Code, rec.Body.String())
	}

	// Chunked request (unknown length): the read itself trips MaxBytesReader.
	req := httptest.NewRequest(http.MethodPost, "/hooks/large-json", strings.NewReader(strings.Repeat("x", 100)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected status 413 while reading oversized body, got %d: %q", rec.Code, rec.Body.String())
	}
}

func TestRequestBodyLimitDisabled(t *testing.T) {
	withMaxBodySize(t, 0)
	handler := newTestHandler(t, noCommandHook("unlimited-json"))

	rec := doRequest(t, handler, http.MethodPost, "/hooks/unlimited-json",
		strings.NewReader(`{"data":"`+strings.Repeat("a", 1000)+`"}`),
		"application/json")

	if rec.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("body limit disabled, but request was rejected with 413: %q", rec.Body.String())
	}
}

func TestMultipartBodyTooLarge(t *testing.T) {
	withMaxBodySize(t, 256)
	// Force every file part onto disk so temp files are actually created.
	previousMem := *maxMultipartMem
	*maxMultipartMem = 1
	t.Cleanup(func() {
		*maxMultipartMem = previousMem
	})

	handler := newTestHandler(t, noCommandHook("large-multipart"))

	var payload bytes.Buffer
	writer := multipart.NewWriter(&payload)
	part, err := writer.CreateFormFile("upload", "blob.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("z"), 4096)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	before := countMultipartTempFiles(t)
	rec := doRequest(t, handler, http.MethodPost, "/hooks/large-multipart",
		bytes.NewReader(payload.Bytes()), writer.FormDataContentType())
	after := countMultipartTempFiles(t)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected status 413 for oversized multipart body, got %d: %q", rec.Code, rec.Body.String())
	}
	if after != before {
		t.Fatalf("multipart temp files leaked: %d before, %d after", before, after)
	}
}

func TestMultipartTempFilesRemoved(t *testing.T) {
	withMaxBodySize(t, 0)
	previousMem := *maxMultipartMem
	*maxMultipartMem = 1
	t.Cleanup(func() {
		*maxMultipartMem = previousMem
	})

	handler := newTestHandler(t, noCommandHook("multipart-cleanup"))

	var payload bytes.Buffer
	writer := multipart.NewWriter(&payload)
	if err := writer.WriteField("payload", `{"event":"media.play"}`); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("thumb", "thumb.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("b"), 8192)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	before := countMultipartTempFiles(t)
	rec := doRequest(t, handler, http.MethodPost, "/hooks/multipart-cleanup",
		bytes.NewReader(payload.Bytes()), writer.FormDataContentType())
	after := countMultipartTempFiles(t)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %q", rec.Code, rec.Body.String())
	}
	if after != before {
		t.Fatalf("multipart temp files leaked: %d before, %d after", before, after)
	}
}

func TestMultipartRawBodyAvailableForSignature(t *testing.T) {
	withMaxBodySize(t, 0)
	previousMem := *maxMultipartMem
	*maxMultipartMem = 1
	t.Cleanup(func() {
		*maxMultipartMem = previousMem
	})

	const secret = "mysecret"
	signatureHook := hook.Hook{
		ID:              "multipart-signature",
		ResponseMessage: "ok",
		TriggerRule: &hook.Rules{
			Match: &hook.MatchRule{
				Type:   hook.MatchHMACSHA1,
				Secret: secret,
				Parameter: hook.Argument{
					Source: "header",
					Name:   "X-Hub-Signature",
				},
			},
		},
	}
	handler := newTestHandler(t, signatureHook)

	var payload bytes.Buffer
	writer := multipart.NewWriter(&payload)
	part, err := writer.CreateFormFile("upload", "blob.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("s"), 4096)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write(payload.Bytes())
	validSignature := "sha1=" + hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest(http.MethodPost, "/hooks/multipart-signature", bytes.NewReader(payload.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("X-Hub-Signature", validSignature)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected valid multipart signature to pass, got %d: %q", rec.Code, rec.Body.String())
	}

	// A wrong signature must still be rejected, proving the check runs on
	// the captured raw bytes.
	req = httptest.NewRequest(http.MethodPost, "/hooks/multipart-signature", bytes.NewReader(payload.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("X-Hub-Signature", "sha1=0000000000000000000000000000000000000000")

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected invalid signature to be rejected, got 200")
	}
}

func TestJSONRawBodyAvailableForSignature(t *testing.T) {
	withMaxBodySize(t, 1<<20)

	const secret = "mysecret"
	signatureHook := hook.Hook{
		ID:              "json-signature",
		ResponseMessage: "ok",
		TriggerRule: &hook.Rules{
			Match: &hook.MatchRule{
				Type:   hook.MatchHMACSHA1,
				Secret: secret,
				Parameter: hook.Argument{
					Source: "header",
					Name:   "X-Hub-Signature",
				},
			},
		},
	}
	handler := newTestHandler(t, signatureHook)

	body := []byte(`{"event":"push"}`)
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write(body)
	validSignature := "sha1=" + hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest(http.MethodPost, "/hooks/json-signature", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hub-Signature", validSignature)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected valid JSON signature to pass, got %d: %q", rec.Code, rec.Body.String())
	}
}

func countMultipartTempFiles(t *testing.T) int {
	t.Helper()

	matches, err := filepath.Glob(filepath.Join(os.TempDir(), "multipart-*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(matches)
}

func TestRejectRequestBodyTooLargeResponse(t *testing.T) {
	withMaxBodySize(t, 10)
	handler := newTestHandler(t, noCommandHook("status-check"))

	rec := doRequest(t, handler, http.MethodPost, "/hooks/status-check",
		strings.NewReader(fmt.Sprintf(`{"x":%q}`, strings.Repeat("m", 50))),
		"application/json")

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("expected Connection: close header, got %q", rec.Header().Get("Connection"))
	}
}
