package main

import (
	"archive/zip"
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
)

/*
	Import of a configuration backup.

	An import that fails must leave the running configuration on disk, otherwise
	every proxy rule is gone after the next restart.
*/

const liveRule = "conf/proxy/live.config"

// newImportTestEnv gives a test its own working directory with one live proxy rule.
func newImportTestEnv(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())

	oldFolder, oldLogger, oldDB := CONF_FOLDER, SystemWideLogger, sysdb
	t.Cleanup(func() {
		CONF_FOLDER, SystemWideLogger, sysdb = oldFolder, oldLogger, oldDB
	})

	l, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	SystemWideLogger = l
	CONF_FOLDER = "./conf"
	writeTestFile(t, liveRule, "live")
}

func writeTestFile(t *testing.T, name string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// testZip stores name, content pairs without compression.
func testZip(t *testing.T, entries ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zipWriter := zip.NewWriter(&buf)
	for i := 0; i < len(entries); i += 2 {
		entry, err := zipWriter.CreateHeader(&zip.FileHeader{Name: entries[i], Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(entries[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func importTestZip(t *testing.T, content []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "backup.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/conf/import", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	w := httptest.NewRecorder()
	ImportConfigFromZip(w, r)
	return w
}

func assertFile(t *testing.T, name string, want string) {
	t.Helper()
	got, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s contains %q, want %q", name, got, want)
	}
}

func backupFolders(t *testing.T) []string {
	t.Helper()
	folders, err := filepath.Glob("conf.old_*")
	if err != nil {
		t.Fatal(err)
	}
	return folders
}

func TestImportConfigReplacesFolder(t *testing.T) {
	newImportTestEnv(t)

	w := importTestZip(t, testZip(t, "conf/proxy/new.config", "new", "conf/acme_conf.json", "{}"))
	if w.Code != http.StatusOK {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	assertFile(t, "conf/proxy/new.config", "new")
	assertFile(t, "conf/acme_conf.json", "{}")
	if _, err := os.Stat(liveRule); !os.IsNotExist(err) {
		t.Fatalf("the old rule is still in the restored folder: %v", err)
	}
	backups := backupFolders(t)
	if len(backups) != 1 {
		t.Fatalf("got backups %v, want one", backups)
	}
	assertFile(t, filepath.Join(backups[0], "proxy", "live.config"), "live")
}

func TestFailedImportKeepsConfig(t *testing.T) {
	good := testZip(t, "conf/proxy/new.config", "new rule", "conf/acme_conf.json", "{}")

	tests := []struct {
		name string
		zip  []byte
	}{
		{"cut off", good[:len(good)*8/10]},
		{"damaged entry", bytes.Replace(good, []byte("new rule"), []byte("new rul?"), 1)},
		{"other file in the zip", testZip(t, "conf/proxy/new.config", "new", "readme.txt", "x")},
		{"no configuration in the zip", testZip(t)},
		// Passes the check, then fails while unpacking: proxy is a file and a folder
		{"unpacking fails", testZip(t, "conf/proxy", "", "conf/proxy/new.config", "new")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newImportTestEnv(t)
			if w := importTestZip(t, tt.zip); w.Code != http.StatusInternalServerError {
				t.Fatalf("got %d: %s", w.Code, w.Body)
			}
			assertFile(t, liveRule, "live")
			if files, _ := filepath.Glob("conf/*/*"); len(files) != 1 {
				t.Fatalf("got files %v, want only the live rule", files)
			}
			if backups := backupFolders(t); len(backups) != 0 {
				t.Fatalf("backup not moved back: %v", backups)
			}
		})
	}
}

func TestFailedImportKeepsDatabaseOpen(t *testing.T) {
	newImportTestEnv(t)
	db, err := database.NewDatabase("sys.db", database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	sysdb = db
	t.Cleanup(db.Close)
	if err := db.NewTable("settings"); err != nil {
		t.Fatal(err)
	}

	w := importTestZip(t, testZip(t, "sys.db", "x", "conf/proxy/new.config", "new", "readme.txt", "x"))
	if !strings.Contains(w.Body.String(), "Invalid zip file structure") {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	if err := db.Write("settings", "key", "value"); err != nil {
		t.Fatalf("the database is closed after a refused import: %v", err)
	}
}

func TestFailedDatabaseRestoreKeepsConfig(t *testing.T) {
	newImportTestEnv(t)
	db, err := database.NewDatabase("live.db", database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	sysdb = db
	// A folder with this name can't be replaced by the new file
	writeTestFile(t, "sys.db/file", "x")

	w := importTestZip(t, testZip(t, "conf/proxy/new.config", "new", "sys.db", "x"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "please restart Zoraxy") {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	assertFile(t, liveRule, "live")
}
