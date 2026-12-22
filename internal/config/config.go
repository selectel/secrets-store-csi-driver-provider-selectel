// Package config parses and validates the parameters of a CSI Mount request.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DefaultAuthURL is the Keystone endpoint used when authURL is not set.
const DefaultAuthURL = "https://cloud.api.selcloud.ru/identity/v3"

// DefaultFileMode is used when the driver sends no permission.
const DefaultFileMode int32 = 0o644

const maxFileMode = 0o777

// Config is the validated Mount request.
type Config struct {
	AccountID, ProjectID, AuthURL string
	APIURL                        string // empty means the SDK default
	CABundle                      []byte
	Username, Password            string
	FileMode                      int32
	PodNamespace, PodName         string // for logs only
	Objects                       []Object
}

// Object is one secret to fetch and write as a file.
type Object struct {
	Key      string
	Latest   bool   // true when version is empty or "latest" (case-insensitive)
	Version  uint64 // used when Latest is false
	Property string // gjson path, empty means the whole value
	FileName string // defaults to Key
}

// Parse validates the attributes, secrets and permission strings of a MountRequest.
// Errors are configuration errors and never contain the password.
func Parse(attributes, secrets, permission string) (Config, error) {
	attrs, err := decodeStringMap(attributes)
	if err != nil {
		return Config{}, fmt.Errorf("attributes: %w", err)
	}

	cfg := Config{
		AccountID:    attrs["accountID"],
		ProjectID:    attrs["projectID"],
		AuthURL:      attrs["authURL"],
		APIURL:       attrs["apiURL"],
		PodName:      attrs["csi.storage.k8s.io/pod.name"],
		PodNamespace: attrs["csi.storage.k8s.io/pod.namespace"],
	}
	if caBundle := attrs["caBundle"]; caBundle != "" {
		cfg.CABundle = []byte(caBundle)
	}
	if cfg.AccountID == "" {
		return Config{}, errors.New("parameter accountID is required")
	}
	if cfg.ProjectID == "" {
		return Config{}, errors.New("parameter projectID is required")
	}
	if cfg.AuthURL == "" {
		cfg.AuthURL = DefaultAuthURL
	}

	if cfg.FileMode, err = parsePermission(permission); err != nil {
		return Config{}, err
	}

	// The decode error is dropped on purpose: it may quote part of the secrets payload.
	creds, err := decodeStringMap(secrets)
	if err != nil || creds["username"] == "" || creds["password"] == "" {
		return Config{}, errors.New("nodePublishSecretRef must contain username and password")
	}
	cfg.Username, cfg.Password = creds["username"], creds["password"]

	rawObjects := attrs["objects"]
	if strings.TrimSpace(rawObjects) == "" {
		return Config{}, errors.New("parameter objects is required")
	}
	if cfg.Objects, err = parseObjects(rawObjects); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeStringMap decodes a JSON object; "null" gives an empty map.
func decodeStringMap(raw string) (map[string]string, error) {
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

func parsePermission(permission string) (int32, error) {
	p := strings.Trim(permission, `"`)
	if p == "" {
		return DefaultFileMode, nil
	}
	mode, err := strconv.ParseInt(p, 10, 32)
	if err != nil || mode < 0 || mode > maxFileMode {
		return 0, fmt.Errorf("invalid permission %q: expected a decimal file mode in 0..511", permission)
	}
	return int32(mode), nil
}
