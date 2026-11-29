package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/adnanh/webhook/internal/hook"
	"github.com/gorilla/mux"
)

func writeSnapshotTestHooks(t *testing.T, path string, ids ...string) {
	t.Helper()

	hooks := make([]hook.Hook, 0, len(ids))
	for _, id := range ids {
		hooks = append(hooks, hook.Hook{
			ID:              id,
			ResponseMessage: id,
		})
	}

	data, err := json.Marshal(hooks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadSnapshotTestHooks(t *testing.T, paths ...string) {
	t.Helper()

	snapshot, err := loadHooksSnapshot(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	loadedHooks.Store(snapshot)
}

func restoreSnapshotTestHooks(t *testing.T) {
	t.Helper()

	snapshot := loadedHooks.Load()
	logOutput := log.Writer()
	t.Cleanup(func() {
		loadedHooks.Store(snapshot)
		log.SetOutput(logOutput)
	})
}

func TestHookSnapshotReloadKeepsPreviousSnapshotOnFailure(t *testing.T) {
	restoreSnapshotTestHooks(t)

	dir := t.TempDir()
	first := filepath.Join(dir, "first.json")
	second := filepath.Join(dir, "second.json")
	writeSnapshotTestHooks(t, first, "old-first")
	writeSnapshotTestHooks(t, second, "old-second")
	loadSnapshotTestHooks(t, first, second)

	writeSnapshotTestHooks(t, first, "new-first")
	reloadHooks(first)

	snapshot := loadedHooks.Load()
	if snapshot.match("new-first") == nil || snapshot.match("old-first") != nil {
		t.Fatal("valid reload did not replace the hook from the changed file")
	}
	if snapshot.match("old-second") == nil {
		t.Fatal("valid reload unexpectedly changed hooks from another file")
	}

	if err := os.WriteFile(first, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadHooks(first)

	snapshot = loadedHooks.Load()
	if snapshot.match("new-first") == nil {
		t.Fatal("invalid reload replaced the previous snapshot")
	}

	writeSnapshotTestHooks(t, first, "old-second")
	reloadHooks(first)

	snapshot = loadedHooks.Load()
	if snapshot.match("new-first") == nil || snapshot.match("old-second") == nil {
		t.Fatal("reload with a duplicate hook ID replaced the previous snapshot")
	}
}

func TestHookSnapshotReloadAllPublishesAtomicSnapshots(t *testing.T) {
	restoreSnapshotTestHooks(t)

	log.SetOutput(io.Discard)

	dir := t.TempDir()
	first := filepath.Join(dir, "first.json")
	second := filepath.Join(dir, "second.json")
	writeSnapshotTestHooks(t, first, "old-first")
	writeSnapshotTestHooks(t, second, "old-second")
	loadSnapshotTestHooks(t, first, second)

	stop := make(chan struct{})
	errs := make(chan error, 1)
	var wg sync.WaitGroup
	stopped := false
	defer func() {
		if !stopped {
			close(stop)
			wg.Wait()
		}
	}()

	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()

			ids := []string{"old-first", "old-second", "new-first", "new-second"}
			for request := 0; ; request++ {
				select {
				case <-stop:
					return
				default:
				}

				id := ids[(worker+request)%len(ids)]
				req := httptest.NewRequest(http.MethodPost, "/hooks/"+id, nil)
				req = mux.SetURLVars(req, map[string]string{"id": id})
				rec := httptest.NewRecorder()

				hookHandler(rec, req)

				if rec.Code == http.StatusOK && rec.Body.String() != id {
					select {
					case errs <- fmt.Errorf("hook %q returned body %q", id, rec.Body.String()):
					default:
					}
					return
				}
				if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
					select {
					case errs <- fmt.Errorf("hook %q returned status %d", id, rec.Code):
					default:
					}
					return
				}
			}
		}(worker)
	}

	for i := 0; i < 20; i++ {
		version := "old"
		if i%2 == 0 {
			version = "new"
		}

		writeSnapshotTestHooks(t, first, version+"-first")
		writeSnapshotTestHooks(t, second, version+"-second")
		reloadAllHooks()

		snapshot := loadedHooks.Load()
		oldFirst := snapshot.match("old-first") != nil
		oldSecond := snapshot.match("old-second") != nil
		newFirst := snapshot.match("new-first") != nil
		newSecond := snapshot.match("new-second") != nil

		if !((oldFirst && oldSecond && !newFirst && !newSecond) ||
			(newFirst && newSecond && !oldFirst && !oldSecond)) {
			t.Fatalf("published a mixed hook snapshot: old=(%t,%t) new=(%t,%t)",
				oldFirst, oldSecond, newFirst, newSecond)
		}
	}

	close(stop)
	wg.Wait()
	stopped = true
	close(errs)

	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}
