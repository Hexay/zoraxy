package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/tlscert"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	Reverse Proxy Configs

	The following section handle
	the reverse proxy configs
*/

type Record struct {
	ProxyType               string
	Rootname                string
	ProxyTarget             string
	UseTLS                  bool
	BypassGlobalTLS         bool
	SkipTlsValidation       bool
	RequireBasicAuth        bool
	BasicAuthCredentials    []*dynamicproxy.BasicAuthCredentials
	BasicAuthExceptionRules []*dynamicproxy.BasicAuthExceptionRule
}

/*
Load Reverse Proxy Config from file and append it to current runtime proxy router
*/
func LoadReverseProxyConfig(configFilepath string) error {
	thisConfigEndpoint, err := ParseReverseProxyConfig(configFilepath)
	if err != nil {
		return err
	}

	switch thisConfigEndpoint.ProxyType {
	case dynamicproxy.ProxyTypeRoot:
		// This is a root config file
		rootProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&thisConfigEndpoint)
		if err != nil {
			return err
		}

		if err := dynamicProxyRouter.SetProxyRouteAsRoot(rootProxyEndpoint); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to set proxy route as root", err)
		}

	case dynamicproxy.ProxyTypeHost:
		// This is a host config file
		readyProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&thisConfigEndpoint)
		if err != nil {
			return err
		}

		if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyProxyEndpoint); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
		}
	default:
		return errors.New("not supported proxy type")
	}

	SystemWideLogger.PrintAndLog("proxy-config", thisConfigEndpoint.RootOrMatchingDomain+" -> "+loadbalance.GetUpstreamsAsString(thisConfigEndpoint.ActiveOrigins)+" routing rule loaded", nil)
	return nil
}

/*
Read a proxy rule file and return it as a proxy endpoint that is not yet prepared
for routing. Start up and the reload from disk both read rule files through this.
*/
func ParseReverseProxyConfig(configFilepath string) (dynamicproxy.ProxyEndpoint, error) {
	// Load the config file from disk
	thisConfigEndpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpointConfig, err := os.ReadFile(configFilepath)
	if err != nil {
		return thisConfigEndpoint, err
	}

	// Parse it into dynamic proxy endpoint
	err = json.Unmarshal(endpointConfig, &thisConfigEndpoint)
	if err != nil {
		return thisConfigEndpoint, err
	}

	// Make sure the tags are not nil
	if thisConfigEndpoint.Tags == nil {
		thisConfigEndpoint.Tags = []string{}
	}

	// Make sure the TLS options are not nil
	if thisConfigEndpoint.TlsOptions == nil {
		thisConfigEndpoint.TlsOptions = tlscert.GetDefaultHostSpecificTlsBehavior()
	}

	// Matching domain not set. Assume root
	if thisConfigEndpoint.RootOrMatchingDomain == "" {
		thisConfigEndpoint.RootOrMatchingDomain = "/"
	}

	return thisConfigEndpoint, nil
}

func filterProxyConfigFilename(filename string) string {
	// Filter out wildcard characters
	filename = strings.ReplaceAll(filename, "*", "(ST)")
	filename = strings.ReplaceAll(filename, "?", "(QM)")
	filename = strings.ReplaceAll(filename, "[", "(OB)")
	filename = strings.ReplaceAll(filename, "]", "(CB)")
	filename = strings.ReplaceAll(filename, "#", "(HT)")
	return filepath.ToSlash(filename)
}

func SaveReverseProxyConfig(endpoint *dynamicproxy.ProxyEndpoint) error {
	// Get filename for saving
	filename := filepath.Join(CONF_HTTP_PROXY, endpoint.RootOrMatchingDomain+".config")
	if endpoint.ProxyType == dynamicproxy.ProxyTypeRoot {
		filename = filepath.Join(CONF_HTTP_PROXY, "root.config")
	}

	filename = filterProxyConfigFilename(filename)

	// Save config to file
	js, err := json.MarshalIndent(endpoint, "", " ")
	if err != nil {
		return err
	}

	return os.WriteFile(filename, js, 0o775)
}

func RemoveReverseProxyConfig(endpoint string) error {
	filename := filepath.Join(CONF_HTTP_PROXY, endpoint+".config")
	if endpoint == "/" {
		filename = filepath.Join(CONF_HTTP_PROXY, "/root.config")
	}

	filename = filterProxyConfigFilename(filename)

	if !utils.FileExists(filename) {
		return errors.New("target endpoint not exists")
	}
	return os.Remove(filename)
}

// Get the default root config that point to the internal static web server
// this will be used if root config is not found (new deployment / missing root.config file)
func GetDefaultRootConfig() (*dynamicproxy.ProxyEndpoint, error) {
	// Get the default proxy endpoint
	rootProxyEndpointConfig := dynamicproxy.GetDefaultProxyEndpoint()
	rootProxyEndpointConfig.ProxyType = dynamicproxy.ProxyTypeRoot
	rootProxyEndpointConfig.RootOrMatchingDomain = "/"
	rootProxyEndpointConfig.ActiveOrigins = []*loadbalance.Upstream{
		{
			OriginIpOrDomain:    "127.0.0.1:" + staticWebServer.GetListeningPort(),
			RequireTLS:          false,
			SkipCertValidations: false,
			Weight:              0,
		},
	}
	rootProxyEndpointConfig.DefaultSiteOption = dynamicproxy.DefaultSite_InternalStaticWebServer
	rootProxyEndpointConfig.DefaultSiteValue = ""

	// Default settings
	rootProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&rootProxyEndpointConfig)
	if err != nil {
		return nil, err
	}

	return rootProxyEndpoint, nil
}

/*
	Importer and Exporter of Zoraxy proxy config
*/

func ExportConfigAsZip(w http.ResponseWriter, r *http.Request) {
	// Include the system database in backup snapshot?
	includeSysDB, _ := utils.GetBool(r, "includeDB")

	// Specify the folder path to be zipped
	if !utils.FileExists(CONF_FOLDER) {
		SystemWideLogger.PrintAndLog("Backup", "Configuration folder not found", nil)
		return
	}
	folderPath := CONF_FOLDER

	// Set the Content-Type header to indicate it's a zip file
	w.Header().Set("Content-Type", "application/zip")
	// Set the Content-Disposition header to specify the file name, add timestamp to the filename
	w.Header().Set("Content-Disposition", "attachment; filename=\"zoraxy-config-"+time.Now().Format("2006-01-02-15-04-05")+".zip\"")

	// Create a zip writer
	zipWriter := zip.NewWriter(w)
	defer func() {
		if err := zipWriter.Close(); err != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to close zip writer", err)
		}
	}()

	// Walk through the folder and add files to the zip
	err := filepath.Walk(folderPath, func(filePath string, fileInfo os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if folderPath == filePath {
			// Skip root folder
			return nil
		}

		// Create a new file in the zip
		if !utils.IsDir(filePath) {
			zipFile, err := zipWriter.Create(filePath)
			if err != nil {
				return err
			}

			// Open the file on disk
			file, err := os.Open(filePath)
			if err != nil {
				return err
			}
			defer func() {
				if err := file.Close(); err != nil {
					SystemWideLogger.PrintAndLog("Backup", "Unable to close config file", err)
				}
			}()

			// Copy the file contents to the zip file
			_, err = io.Copy(zipFile, file)
			if err != nil {
				return err
			}
		}

		return nil
	})

	if includeSysDB {
		// Also zip in the sysdb
		zipFile, err := zipWriter.Create("sys.db")
		if err != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to zip sysdb", err)
			return
		}

		// Open the file on disk
		file, err := os.Open(*path_database)
		if err != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to open sysdb", err)
			return
		}
		defer func() {
			if err := file.Close(); err != nil {
				SystemWideLogger.PrintAndLog("Backup", "Unable to close sysdb file", err)
			}
		}()

		// Copy the file contents to the zip file
		_, err = io.Copy(zipFile, file)
		if err != nil {
			SystemWideLogger.Println(err)
			return
		}

	}

	if err != nil {
		// Handle the error and send an HTTP response with the error message
		http.Error(w, fmt.Sprintf("Failed to zip folder: %v", err), http.StatusInternalServerError)
		return
	}
}

func ImportConfigFromZip(w http.ResponseWriter, r *http.Request) {
	// Check if the request is a POST with a file upload
	if r.Method != http.MethodPost {
		http.Error(w, "Invalid request method", http.StatusBadRequest)
		return
	}

	// Max file size limit (10 MB in this example)
	if err := r.ParseMultipartForm(10 << 20); err != nil {
		SystemWideLogger.PrintAndLog("Backup", "Failed to parse uploaded config form", err)
	}

	// Get the uploaded file
	file, handler, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "Failed to retrieve uploaded file", http.StatusInternalServerError)
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to close uploaded file", err)
		}
	}()

	if filepath.Ext(handler.Filename) != ".zip" {
		http.Error(w, "Upload file is not a zip file", http.StatusInternalServerError)
		return
	}

	// Open the zip file
	zipReader, err := zip.NewReader(file, handler.Size)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to open zip file: %v", err), http.StatusInternalServerError)
		return
	}

	// Check all names before anything is unpacked
	var configFiles []*zip.File
	var databaseFile *zip.File
	for _, zipFile := range zipReader.File {
		// Sanitize the file name to prevent path traversal (zip-slip)
		cleanedName := cleanZipFileName(zipFile)
		cleanedNameSlash := filepath.ToSlash(cleanedName)
		if cleanedNameSlash == "sys.db" {
			databaseFile = zipFile
		} else if strings.HasPrefix(cleanedNameSlash, "conf/") {
			// Resolve to absolute path and verify it stays within the target directory
			absTargetDir, _ := filepath.Abs(CONF_FOLDER)
			absFilePath, _ := filepath.Abs(cleanedName)
			if !strings.HasPrefix(absFilePath, absTargetDir+string(os.PathSeparator)) {
				http.Error(w, "Invalid file path in zip", http.StatusBadRequest)
				return
			}
			configFiles = append(configFiles, zipFile)
		} else {
			// Malformed zip file.
			http.Error(w, "Invalid zip file structure or version too old", http.StatusInternalServerError)
			return
		}
	}
	if len(configFiles) == 0 {
		http.Error(w, "No configuration found in zip file", http.StatusInternalServerError)
		return
	}

	if err := restoreConfig(configFiles, databaseFile); err != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to restore configuration", err)
		http.Error(w, fmt.Sprintf("Failed to restore configuration: %v", err), http.StatusInternalServerError)
		return
	}

	// Send a success response
	w.WriteHeader(http.StatusOK)
	SystemWideLogger.Println("Configuration restored")
	if _, err := fmt.Fprintln(w, "Configuration restored"); err != nil {
		SystemWideLogger.Println(err)
	}

	if databaseFile != nil {
		go func() {
			SystemWideLogger.Println("Database altered. Restarting in 3 seconds...")
			time.Sleep(3 * time.Second)
			os.Exit(0)
		}()
	}
}

// restoreLock keeps two imports from using the same temporary files
var restoreLock sync.Mutex

// restoreConfig replaces the configuration folder, and the system database if the
// backup has one. Both are unpacked next to the live files first, so a failure
// or a killed process leaves the live ones alone.
func restoreConfig(configFiles []*zip.File, databaseFile *zip.File) error {
	restoreLock.Lock()
	defer restoreLock.Unlock()

	const newDatabase = "sys.db.restoring"
	newFolder := filepath.Clean(CONF_FOLDER) + ".restoring"
	removeNew := func() error { return errors.Join(os.RemoveAll(newFolder), os.RemoveAll(newDatabase)) }
	if err := removeNew(); err != nil {
		return err
	}
	defer func() {
		if err := removeNew(); err != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to remove temporary restore files", err)
		}
	}()

	if err := extractConfig(configFiles, newFolder); err != nil {
		return err
	}
	if databaseFile == nil {
		return replaceConfigFolder(configFiles, newFolder)
	}
	if err := errors.Join(extractZipFile(databaseFile, newDatabase), os.Chmod(newDatabase, 0o600)); err != nil {
		return err
	}

	// Sysdb replacement. Close the database and restore
	sysdb.Close()
	err := os.Rename(newDatabase, "sys.db")
	if err != nil {
		// It can't be replaced, for example because it is a mount point
		SystemWideLogger.PrintAndLog("Backup", "Unable to replace the database file, writing into it instead", err)
		err = overwriteDatabase(databaseFile)
	}
	if err == nil {
		err = replaceConfigFolder(configFiles, newFolder)
	}
	if err != nil {
		return fmt.Errorf("%w; please restart Zoraxy, its database is closed", err)
	}
	return nil
}

// overwriteDatabase writes into the existing file and puts its old content back on an error
func overwriteDatabase(databaseFile *zip.File) error {
	oldDatabase, err := os.ReadFile("sys.db")
	if err != nil {
		return err
	}
	if err := extractZipFile(databaseFile, "sys.db"); err != nil {
		return errors.Join(err, os.WriteFile("sys.db", oldDatabase, 0o600))
	}
	return nil
}

// replaceConfigFolder puts newFolder, which holds the unpacked files, in place of
// the live folder
func replaceConfigFolder(configFiles []*zip.File, newFolder string) error {
	// Backup the old config to old
	backupPath := CONF_FOLDER + ".old_" + strconv.Itoa(int(time.Now().Unix()))
	if err := os.Rename(CONF_FOLDER, backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		// It can't be renamed, for example because it is a mount point
		SystemWideLogger.PrintAndLog("Backup", "Unable to backup old configuration folder", err)
		return extractConfig(configFiles, CONF_FOLDER)
	}
	if err := os.Rename(newFolder, CONF_FOLDER); err != nil {
		return errors.Join(err, os.Rename(backupPath, CONF_FOLDER))
	}
	return nil
}

// extractConfig unpacks the files, whose names the caller has checked, into folder
func extractConfig(configFiles []*zip.File, folder string) error {
	absConfig, err := filepath.Abs(CONF_FOLDER)
	if err != nil {
		return err
	}
	for _, zipFile := range configFiles {
		absName, err := filepath.Abs(cleanZipFileName(zipFile))
		if err != nil {
			return err
		}
		name, err := filepath.Rel(absConfig, absName)
		if err != nil {
			return err
		}
		if err := extractZipFile(zipFile, filepath.Join(folder, name)); err != nil {
			return err
		}
	}
	return nil
}

func cleanZipFileName(zipFile *zip.File) string {
	return filepath.Clean(filepath.FromSlash(zipFile.Name))
}

func extractZipFile(zipFile *zip.File, name string) error {
	fmt.Println("Restoring: " + filepath.ToSlash(cleanZipFileName(zipFile)))
	if err := os.MkdirAll(filepath.Dir(name), 0o775); err != nil {
		return err
	}
	rc, err := zipFile.Open()
	if err != nil {
		return err
	}
	newFile, err := os.Create(name)
	if err != nil {
		return errors.Join(err, rc.Close())
	}
	_, err = io.Copy(newFile, rc)
	return errors.Join(err, newFile.Close(), rc.Close())
}

func handleLoggerConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		logger.HandleGetLogConfig(CONF_LOG_CONFIG)(w, r)
	case http.MethodPost:
		logger.HandleUpdateLogConfig(CONF_LOG_CONFIG, SystemWideLogger)(w, r)
	default:
		utils.SendErrorResponse(w, "Method not allowed")
	}
}
