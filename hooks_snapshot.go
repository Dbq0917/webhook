package main

import (
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"

	"github.com/adnanh/webhook/internal/hook"
)

// hooksSnapshot is an immutable view of all loaded hooks. A snapshot is fully
// built and validated before it is published, so request handlers always see a
// consistent configuration.
type hooksSnapshot struct {
	files       hook.HooksFiles
	hooksByFile map[string]hook.Hooks
	hooks       hook.Hooks
}

var (
	loadedHooks atomic.Pointer[hooksSnapshot]
	reloadMu    sync.Mutex
)

func (s *hooksSnapshot) match(id string) *hook.Hook {
	if s == nil {
		return nil
	}

	return s.hooks.Match(id)
}

func (s *hooksSnapshot) len() int {
	if s == nil {
		return 0
	}

	return len(s.hooks)
}

func matchLoadedHook(id string) *hook.Hook {
	return loadedHooks.Load().match(id)
}

func lenLoadedHooks() int {
	return loadedHooks.Load().len()
}

func makeHooksSnapshot(files hook.HooksFiles, hooksByFile map[string]hook.Hooks) (*hooksSnapshot, error) {
	snapshot := &hooksSnapshot{
		files:       append(hook.HooksFiles(nil), files...),
		hooksByFile: make(map[string]hook.Hooks, len(hooksByFile)),
		hooks:       make(hook.Hooks, 0),
	}
	seenHookIDs := make(map[string]struct{})

	for _, filePath := range files {
		hooks, ok := hooksByFile[filePath]
		if !ok {
			continue
		}

		for _, h := range hooks {
			if _, ok := seenHookIDs[h.ID]; ok {
				return nil, fmt.Errorf("hook with the id %s has already been loaded!\nplease check your hooks file for duplicate hooks ids!", h.ID)
			}

			seenHookIDs[h.ID] = struct{}{}
		}

		snapshot.hooksByFile[filePath] = hooks
		snapshot.hooks = append(snapshot.hooks, hooks...)
	}

	return snapshot, nil
}

func loadHooksSnapshot(files hook.HooksFiles, ignoreLoadErrors bool) (*hooksSnapshot, error) {
	hooksByFile := make(map[string]hook.Hooks)
	loadedFiles := make(hook.HooksFiles, 0, len(files))

	for _, hooksFilePath := range files {
		log.Printf("attempting to load hooks from %s\n", hooksFilePath)

		newHooks := hook.Hooks{}
		if err := newHooks.LoadFromFile(hooksFilePath, *asTemplate); err != nil {
			if !ignoreLoadErrors {
				return nil, fmt.Errorf("couldn't load hooks from file %s: %w", hooksFilePath, err)
			}

			log.Printf("couldn't load hooks from file! %+v\n", err)
			continue
		}

		log.Printf("found %d hook(s) in file\n", len(newHooks))
		hooksByFile[hooksFilePath] = newHooks
		loadedFiles = append(loadedFiles, hooksFilePath)
	}

	snapshot, err := makeHooksSnapshot(loadedFiles, hooksByFile)
	if err != nil {
		return nil, err
	}

	for _, hooksFilePath := range loadedFiles {
		for _, h := range hooksByFile[hooksFilePath] {
			log.Printf("\tloaded: %s\n", h.ID)
		}
	}

	return snapshot, nil
}

func replaceHooksFile(snapshot *hooksSnapshot, hooksFilePath string, hooks hook.Hooks) (*hooksSnapshot, error) {
	files := append(hook.HooksFiles(nil), snapshot.files...)
	found := false
	for _, filePath := range files {
		if filePath == hooksFilePath {
			found = true
			break
		}
	}
	if !found {
		files = append(files, hooksFilePath)
	}

	hooksByFile := make(map[string]hook.Hooks, len(snapshot.hooksByFile)+1)
	for filePath, loaded := range snapshot.hooksByFile {
		hooksByFile[filePath] = loaded
	}
	hooksByFile[hooksFilePath] = hooks

	return makeHooksSnapshot(files, hooksByFile)
}

func reloadHooks(hooksFilePath string) {
	reloadMu.Lock()
	defer reloadMu.Unlock()

	log.Printf("attempting to reload hooks from %s\n", hooksFilePath)

	snapshot := loadedHooks.Load()
	if snapshot == nil {
		var err error
		snapshot, err = loadHooksSnapshot(hooksFiles, false)
		if err != nil {
			log.Printf("couldn't reload hooks: %+v\n", err)
			return
		}
	}

	newHooks := hook.Hooks{}
	if err := newHooks.LoadFromFile(hooksFilePath, *asTemplate); err != nil {
		log.Printf("couldn't load hooks from file! %+v\n", err)
		return
	}

	log.Printf("found %d hook(s) in file\n", len(newHooks))

	snapshot, err := replaceHooksFile(snapshot, hooksFilePath, newHooks)
	if err != nil {
		log.Printf("error: %v\n", err)
		log.Println("reverting hooks back to the previous configuration")
		return
	}

	for _, h := range newHooks {
		log.Printf("\tloaded: %s\n", h.ID)
	}

	loadedHooks.Store(snapshot)
}

func reloadAllHooks() {
	reloadMu.Lock()
	defer reloadMu.Unlock()

	snapshot := loadedHooks.Load()
	var files hook.HooksFiles
	if snapshot != nil {
		files = snapshot.files
	} else {
		files = hooksFiles
	}

	reloaded, err := loadHooksSnapshot(files, false)
	if err != nil {
		log.Printf("couldn't reload hooks: %+v\n", err)
		log.Println("reverting hooks back to the previous configuration")
		return
	}

	loadedHooks.Store(reloaded)
}

func removeHooks(hooksFilePath string) {
	reloadMu.Lock()
	defer reloadMu.Unlock()

	snapshot := loadedHooks.Load()
	if snapshot == nil {
		return
	}

	hooks, ok := snapshot.hooksByFile[hooksFilePath]
	if !ok {
		return
	}

	for _, h := range hooks {
		log.Printf("\tremoving: %s\n", h.ID)
	}

	files := make(hook.HooksFiles, 0, len(snapshot.files))
	for _, filePath := range snapshot.files {
		if filePath != hooksFilePath {
			files = append(files, filePath)
		}
	}

	hooksByFile := make(map[string]hook.Hooks, len(snapshot.hooksByFile)-1)
	for filePath, loaded := range snapshot.hooksByFile {
		if filePath != hooksFilePath {
			hooksByFile[filePath] = loaded
		}
	}

	updated, err := makeHooksSnapshot(files, hooksByFile)
	if err != nil {
		log.Printf("error: %v\n", err)
		return
	}

	loadedHooks.Store(updated)
	hooksFiles = append(hook.HooksFiles(nil), updated.files...)

	log.Printf("removed %d hook(s) that were loaded from file %s\n", len(hooks), hooksFilePath)

	if !*verbose && !*noPanic && lenLoadedHooks() == 0 {
		log.SetOutput(os.Stdout)
		log.Fatalln("couldn't load any hooks from file!\naborting webhook execution since the -verbose flag is set to false.\nIf, for some reason, you want webhook to start without the hooks, either use -verbose flag, or -nopanic")
	}
}
