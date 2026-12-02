package state

import (
	"os"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

// External processes (e.g. `filebrowser user scope-sync` run via docker exec)
// write straight to SQLite and bypass the in-process user cache (30m TTL) and
// the in-memory folder-quota maps. They signal the change by touching a
// sentinel file next to the database; the server watches it and reloads.

func externalChangeSignalPath() string {
	return settings.Config.Server.DatabaseV2.Path + ".external-change"
}

// NotifyExternalChange touches the sentinel file so a running server drops its
// cached user records and folder quotas. Call after writes made by a separate
// process (CLI provisioning commands).
func NotifyExternalChange() {
	path := externalChangeSignalPath()
	now := time.Now()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		logger.Debugf("external change signal: %v", err)
		return
	}
	_ = f.Close()
	_ = os.Chtimes(path, now, now)
}

// watchExternalChangeSignal polls the sentinel file and reloads cached state
// when it changes. Started once per process by initialize (server mode only).
func watchExternalChangeSignal() {
	path := externalChangeSignalPath()
	var lastMod time.Time
	var lastSize int64
	initialized := false
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		if initialized && fi.ModTime().Equal(lastMod) && fi.Size() == lastSize {
			continue
		}
		initialized = true
		lastMod, lastSize = fi.ModTime(), fi.Size()
		clearUserRecordCache()
		reloadFolderQuotas()
		logger.Debugf("reloaded user cache and folder quotas after external change")
	}
}
