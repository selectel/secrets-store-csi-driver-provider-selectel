package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"sigs.k8s.io/yaml"
)

// objectVersion accepts a JSON number or a string: YAML `version: 3` and `version: "3"` are both valid.
type objectVersion struct {
	set    bool
	latest bool
	number uint64
}

func (v *objectVersion) UnmarshalJSON(data []byte) error {
	raw := bytes.TrimSpace(data)
	if bytes.Equal(raw, []byte("null")) {
		return nil
	}

	text := string(raw)
	if len(raw) > 0 && raw[0] == '"' {
		if err := json.Unmarshal(raw, &text); err != nil {
			return fmt.Errorf("invalid version %s: expected a number or \"latest\"", raw)
		}
	}

	v.set = true
	text = strings.TrimSpace(text)
	if text == "" || strings.EqualFold(text, "latest") {
		v.latest = true
		return nil
	}

	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid version %q: expected a number or \"latest\"", text)
	}
	if n == 0 {
		return fmt.Errorf("invalid version %q: versions start at 1, use a positive number or \"latest\"", text)
	}
	v.number = n
	return nil
}

type rawObject struct {
	Key      string        `json:"key"`
	Version  objectVersion `json:"version"`
	Property string        `json:"property"`
	FileName string        `json:"fileName"`
}

func parseObjects(raw string) ([]Object, error) {
	var items []rawObject
	if err := yaml.UnmarshalStrict([]byte(raw), &items); err != nil {
		return nil, fmt.Errorf("parameter objects is not a valid list of objects: %w", err)
	}
	if len(items) == 0 {
		return nil, errors.New("parameter objects must contain at least one object")
	}

	objects := make([]Object, 0, len(items))
	seen := make(map[string]string, len(items))
	for i, item := range items {
		if item.Key == "" {
			return nil, fmt.Errorf("objects[%d]: key is required", i)
		}

		fileName := item.FileName
		if fileName == "" {
			fileName = item.Key
		}
		if err := validateFileName(item.Key, item.FileName, fileName); err != nil {
			return nil, err
		}
		if prev, dup := seen[fileName]; dup {
			return nil, fmt.Errorf("objects %q and %q have the same fileName %q", prev, item.Key, fileName)
		}
		seen[fileName] = item.Key

		obj := Object{
			Key:      item.Key,
			Latest:   !item.Version.set || item.Version.latest,
			Property: item.Property,
			FileName: fileName,
		}
		if !obj.Latest {
			obj.Version = item.Version.number
		}
		objects = append(objects, obj)
	}
	return objects, nil
}

func validateFileName(key, explicit, fileName string) error {
	if strings.ContainsAny(fileName, `/\`) {
		if explicit == "" {
			return fmt.Errorf("object %q: key contains a path separator, set fileName", key)
		}
		return fmt.Errorf("object %q: fileName %q must not contain path separators", key, fileName)
	}
	problem := ""
	switch {
	case strings.ContainsFunc(fileName, unicode.IsControl):
		problem = "control characters"
	case strings.TrimSpace(fileName) != fileName:
		problem = "leading or trailing whitespace"
	}
	if problem != "" {
		if explicit == "" {
			return fmt.Errorf("object %q: key contains %s, set fileName", key, problem)
		}
		return fmt.Errorf("object %q: fileName %q must not contain %s", key, fileName, problem)
	}
	// ".." prefix also rejects the driver's service directories such as "..data".
	if fileName == "." || strings.HasPrefix(fileName, "..") {
		return fmt.Errorf("object %q: fileName %q is not allowed", key, fileName)
	}
	return nil
}
