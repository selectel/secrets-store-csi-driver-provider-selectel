package config

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "s3cr3t-pass"

func attrs(m map[string]string) string {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func validAttrs() map[string]string {
	return map[string]string{
		"accountID": "123456",
		"projectID": "proj-1",
		"objects":   "- key: app-db\n",
	}
}

func validSecrets() string {
	return `{"username":"svc","password":"` + testPassword + `"}`
}

func parseWithObjects(t *testing.T, objects string) (Config, error) {
	t.Helper()
	a := validAttrs()
	a["objects"] = objects
	return Parse(attrs(a), validSecrets(), "420")
}

func TestParseValid(t *testing.T) {
	a := validAttrs()
	a["authURL"] = "http://auth.example/identity/v3"
	a["caBundle"] = "PEM"
	a["objects"] = "- key: app-db\n  property: password\n  fileName: db-password\n"
	a["csi.storage.k8s.io/pod.name"] = "app"
	a["csi.storage.k8s.io/pod.namespace"] = "e2e"
	a["secretProviderClass"] = "selectel-e2e"

	cfg, err := Parse(attrs(a), validSecrets(), "420")
	require.NoError(t, err)

	assert.Equal(t, Config{
		AccountID:    "123456",
		ProjectID:    "proj-1",
		AuthURL:      "http://auth.example/identity/v3",
		CABundle:     []byte("PEM"),
		Username:     "svc",
		Password:     testPassword,
		FileMode:     0o644,
		PodNamespace: "e2e",
		PodName:      "app",
		Objects: []Object{
			{Key: "app-db", Latest: true, Property: "password", FileName: "db-password"},
		},
	}, cfg)
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse(attrs(validAttrs()), validSecrets(), "")
	require.NoError(t, err)
	assert.Empty(t, cfg.AuthURL) // the SDK knows the default Keystone
	assert.Equal(t, DefaultFileMode, cfg.FileMode)
}

func TestParseRequiredParameters(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string)
		want   string
	}{
		{"no accountID", func(m map[string]string) { delete(m, "accountID") }, "accountID"},
		{"no projectID", func(m map[string]string) { delete(m, "projectID") }, "projectID"},
		{"no objects", func(m map[string]string) { delete(m, "objects") }, "objects"},
		{"empty objects", func(m map[string]string) { m["objects"] = "[]" }, "objects"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := validAttrs()
			tt.mutate(a)
			_, err := Parse(attrs(a), validSecrets(), "420")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestParseInvalidAttributes(t *testing.T) {
	_, err := Parse("not json", validSecrets(), "420")
	require.Error(t, err)
}

func TestParseCredentials(t *testing.T) {
	tests := []struct {
		name    string
		secrets string
	}{
		{"null", "null"},
		{"empty", "{}"},
		{"username only", `{"username":"u"}`},
		{"password only", `{"password":"` + testPassword + `"}`},
		{"invalid json", `{"username":"u","password":"` + testPassword},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(attrs(validAttrs()), tt.secrets, "420")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "nodePublishSecretRef must contain username and password")
			assert.NotContains(t, err.Error(), testPassword)
		})
	}
}

func TestParsePermission(t *testing.T) {
	tests := []struct {
		name       string
		permission string
		want       int32
		wantErr    bool
	}{
		{"empty", "", 0o644, false},
		{"420", "420", 0o644, false},
		{"256", "256", 0o400, false},
		{"zero", "0", 0, false},
		{"quoted", `"420"`, 0o644, false},
		{"too big", "512", 0, true},
		{"negative", "-1", 0, true},
		{"not a number", "abc", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(attrs(validAttrs()), validSecrets(), tt.permission)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "permission")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.FileMode)
		})
	}
}

func TestParseObjectVersionNumberOrString(t *testing.T) {
	valid := []struct {
		name    string
		objects string
		want    Object
	}{
		{"number", "- key: k\n  version: 3\n", Object{Key: "k", Version: 3, FileName: "k"}},
		{"string number", "- key: k\n  version: \"3\"\n", Object{Key: "k", Version: 3, FileName: "k"}},
		{"absent", "- key: k\n", Object{Key: "k", Latest: true, FileName: "k"}},
		{"latest", "- key: k\n  version: latest\n", Object{Key: "k", Latest: true, FileName: "k"}},
		{"LATEST", "- key: k\n  version: LATEST\n", Object{Key: "k", Latest: true, FileName: "k"}},
	}
	for _, tt := range valid {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parseWithObjects(t, tt.objects)
			require.NoError(t, err)
			require.Len(t, cfg.Objects, 1)
			assert.Equal(t, tt.want, cfg.Objects[0])
		})
	}

	invalid := []struct{ name, objects string }{
		{"negative", "- key: k\n  version: -1\n"},
		{"fraction", "- key: k\n  version: 1.5\n"},
		{"word", "- key: k\n  version: abc\n"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseWithObjects(t, tt.objects)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid version")
			assert.Contains(t, err.Error(), `expected a number or "latest"`)
		})
	}
}

func TestParseObjectVersionZero(t *testing.T) {
	for _, version := range []string{`0`, `"0"`} {
		t.Run(version, func(t *testing.T) {
			_, err := parseWithObjects(t, "- key: k\n  version: "+version+"\n")
			require.Error(t, err)
			assert.Contains(t, err.Error(), `invalid version "0": versions start at 1`)
		})
	}
}

func TestParseFileNameValidation(t *testing.T) {
	t.Run("default is key", func(t *testing.T) {
		cfg, err := parseWithObjects(t, "- key: app-db\n")
		require.NoError(t, err)
		assert.Equal(t, "app-db", cfg.Objects[0].FileName)
	})

	t.Run("space inside", func(t *testing.T) {
		cfg, err := parseWithObjects(t, "- key: k\n  fileName: my file.txt\n")
		require.NoError(t, err)
		assert.Equal(t, "my file.txt", cfg.Objects[0].FileName)
	})
	t.Run("key with spaces and explicit fileName", func(t *testing.T) {
		cfg, err := parseWithObjects(t, "- key: \" k \"\n  fileName: k\n")
		require.NoError(t, err)
		assert.Equal(t, " k ", cfg.Objects[0].Key)
	})

	tests := []struct {
		name    string
		objects string
		want    string
	}{
		{"slash in key", "- key: a/b\n", "set fileName"},
		{"parent dir", "- key: k\n  fileName: ../x\n", "k"},
		{"absolute", "- key: k\n  fileName: /etc/x\n", "k"},
		{"dotdot data", "- key: k\n  fileName: ..data\n", "k"},
		{"dot", "- key: k\n  fileName: .\n", "k"},
		{"backslash", "- key: k\n  fileName: a\\b\n", "k"},
		{"empty key and fileName", "- key: \"\"\n  fileName: \"\"\n", "key"},
		{"duplicate", "- key: a\n  fileName: same\n- key: b\n  fileName: same\n", "same"},
		{"newline", "- key: k\n  fileName: \"a\\nb\"\n", "control characters"},
		{"tab", "- key: k\n  fileName: \"a\\tb\"\n", "control characters"},
		{"NUL", "- key: k\n  fileName: \"a\\0b\"\n", "control characters"},
		{"DEL", "- key: k\n  fileName: \"a\\x7fb\"\n", "control characters"},
		{"control in key", "- key: \"a\\nb\"\n", "set fileName"},
		{"leading space", "- key: k\n  fileName: \" x\"\n", "whitespace"},
		{"trailing space", "- key: k\n  fileName: \"x \"\n", "whitespace"},
		{"only spaces", "- key: k\n  fileName: \"  \"\n", "whitespace"},
		{"no-break space", "- key: k\n  fileName: \"x\\u00a0\"\n", "whitespace"},
		{"space around key", "- key: \" k \"\n", "set fileName"},
		{"duplicate default", "- key: a\n- key: a\n  property: p\n", "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseWithObjects(t, tt.objects)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestParseObjectsStrict(t *testing.T) {
	t.Run("unknown field", func(t *testing.T) {
		_, err := parseWithObjects(t, "- key: k\n  objectName: x\n")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "objectName")
	})
	t.Run("not a list", func(t *testing.T) {
		_, err := parseWithObjects(t, "key: k\n")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "objects")
	})
	t.Run("empty key", func(t *testing.T) {
		_, err := parseWithObjects(t, "- property: p\n  fileName: f\n")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "key")
	})
}

func TestParseCABundle(t *testing.T) {
	a := validAttrs()
	pem := "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"
	a["caBundle"] = pem
	cfg, err := Parse(attrs(a), validSecrets(), "420")
	require.NoError(t, err)
	assert.Equal(t, []byte(pem), cfg.CABundle)
}
