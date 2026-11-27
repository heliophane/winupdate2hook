package state

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreMissingLoadAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "state.json")
	store := NewStore(path)

	_, exists, err := store.Load()
	if err != nil {
		t.Fatalf("Load missing file error: %v", err)
	}
	if exists {
		t.Fatal("exists = true for missing file, want false")
	}

	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)
	want := State{
		Initialized:   true,
		InitializedAt: now,
		Channels: map[string]ChannelBookmark{
			"System": {LastRecordID: 4242, LastEventUTC: now},
		},
		AwaitingReboot:   true,
		RebootDetectedAt: now,
		RebootBootTime:   now.Add(-time.Hour),
		PendingUpdates: []PendingUpdate{
			{
				EventID:        19,
				Channel:        "System",
				RecordID:       4242,
				TimeCreatedUTC: now,
				Title:          "Cumulative Update (KB5046617)",
				KB:             "KB5046617",
			},
		},
		ConsecutiveFailures: 1,
		NextRetryAt:         now.Add(5 * time.Minute),
		LastError:           "discord returned HTTP 502",
		UpdatedAt:           now,
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	got, exists, err := store.Load()
	if err != nil {
		t.Fatalf("Load() after Save error: %v", err)
	}
	if !exists {
		t.Fatal("exists = false after Save, want true")
	}
	if got.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", got.SchemaVersion, CurrentSchemaVersion)
	}
	if !got.AwaitingReboot || got.Channels["System"].LastRecordID != 4242 || len(got.PendingUpdates) != 1 {
		t.Fatalf("unexpected round-trip state: %#v", got)
	}

	// Overwrite and ensure no leftover temporary files remain.
	want.AwaitingReboot = false
	want.ConsecutiveFailures = 0
	if err := store.Save(want); err != nil {
		t.Fatalf("second Save() error: %v", err)
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("unexpected directory entries after atomic save: %v", entries)
	}
}

func TestStoreCorruptJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	store := NewStore(path)
	_, exists, err := store.Load()
	if !exists || err == nil {
		t.Fatalf("Load corrupt JSON = (exists=%v, err=%v), want exists=true and error", exists, err)
	}
}

func TestStoreConcurrentWritesRaceSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := NewStore(path)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st := State{
				Initialized: true,
				Channels: map[string]ChannelBookmark{
					"System": {LastRecordID: uint64(id + 1)},
				},
			}
			if err := store.Save(st); err != nil {
				t.Errorf("Save(%d): %v", id, err)
			}
			if _, _, err := store.Load(); err != nil {
				t.Errorf("Load(%d): %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	got, exists, err := store.Load()
	if err != nil || !exists || !got.Initialized {
		t.Fatalf("final Load() = (%#v, %v, %v)", got, exists, err)
	}
}

func TestStoreConcurrentSeparateInstances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st := NewStore(path)
			if err := st.Save(State{
				Initialized: true,
				Channels: map[string]ChannelBookmark{
					"System": {LastRecordID: uint64(id + 10)},
				},
			}); err != nil {
				t.Errorf("separate Save(%d): %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	got, exists, err := NewStore(path).Load()
	if err != nil || !exists || !got.Initialized {
		t.Fatalf("final Load() = (%#v, %v, %v)", got, exists, err)
	}
}
