package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	schemaRepo       = `"repository_path":"/git/example.git"`
	schemaUpload     = `"upload_id":"51410cec-4d8e-4800-98b0-023fe276f171"`
	schemaOID        = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	schemaRev        = `"revision":"` + schemaOID + `"`
	schemaStatus     = `{"task":"remote-status",` + schemaRepo + `}`
	schemaInspect    = `{` + schemaUpload + `,` + schemaRepo + `,"task":"remote-status"}`
	schemaDeploy     = `{"task":"deploy",` + schemaRepo + `,` + schemaRev
	schemaPreview    = schemaDeploy + `,"branch":"feature-1","environment":"preview"}`
	schemaLiveFields = schemaDeploy + `,"branch":"main","environment":"live","target_url":"https://live.example.org"`
	schemaLive       = schemaLiveFields + `}`
	schemaOnce       = schemaLiveFields + `,"intent_id":"` + fixtureID + `"}`
	schemaConfirm    = `{"grant_id":"` + fixtureID + `",` + schemaUpload + `,` + schemaRepo + `,"branch":"main",` + schemaRev + `}`
)

func TestTaskRequestSchemas(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		confirm    bool
		lifetime   time.Duration
	}{
		{"status", schemaStatus, false, 30 * time.Second},
		{"inspect", schemaInspect, false, 30 * time.Second},
		{"preview", schemaPreview, false, 600 * time.Second},
		{"short branch", strings.Replace(schemaPreview, "feature-1", "a", 1), false, 600 * time.Second},
		{"full branch", strings.Replace(schemaPreview, "feature-1", strings.Repeat("a", 32), 1), false, 600 * time.Second},
		{"live", schemaLive, false, 600 * time.Second},
		{"once", schemaOnce, false, 600 * time.Second},
		{"confirm", schemaConfirm, true, 0},
		{"confirm preview", strings.Replace(schemaConfirm, "main", "preview", 1), true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, oid := range []string{schemaOID, strings.Repeat("a", 64)} {
				raw := []byte(strings.Replace(tc.body, schemaOID, oid, 1) + "\n")
				if lifetime, ok := validateTaskRequest(raw, tc.confirm); !ok || lifetime != tc.lifetime {
					t.Errorf("valid request got lifetime %v, accepted %t", lifetime, ok)
				}
				if _, ok := validateTaskRequest(raw, !tc.confirm); ok {
					t.Error("accepted request for the other command")
				}
			}
		})
	}
}

func TestTaskRequestSchemaFailures(t *testing.T) {
	for name, raw := range map[string]string{
		"trailing object": schemaStatus + "{}",
		"array":           "[" + schemaStatus + "]",
		"missing repo":    `{"task":"remote-status"}`,
		"duplicate":       `{"ta\u0073k":"deploy",` + schemaStatus[1:],
		"case variant":    strings.Replace(schemaStatus, "task", "TASK", 1),
		"unknown task":    strings.Replace(schemaStatus, "remote-status", "status", 1),
		"full URL":        strings.Replace(schemaStatus, "/git/", "https://example.org/git/", 1),
		"invalid slug":    strings.Replace(schemaStatus, "example", "../example", 1),
		"upstream":        `{"host":"example.org",` + schemaStatus[1:],
		"status branch":   `{"branch":"preview",` + schemaStatus[1:],
		"null selector":   strings.Replace(schemaInspect, schemaUpload, `"upload_id":null`, 1),
		"wrong UUID type": strings.Replace(schemaInspect, schemaUpload, `"upload_id":123`, 1),
		"UUID version":    strings.Replace(schemaInspect, "-4800-", "-5800-", 1),
		"UUID variant":    strings.Replace(schemaInspect, "-98b0-", "-78b0-", 1),
		"uppercase UUID":  strings.Replace(schemaInspect, "0cec", "0CEC", 1),
		"alias":           strings.Replace(schemaInspect, "upload_id", "deploy_id", 1),
		"deploy selector": `{` + schemaUpload + `,` + schemaPreview[1:],
		"main preview":    strings.Replace(schemaPreview, "feature-1", "main", 1),
		"live preview":    strings.Replace(schemaLive, "main", "preview", 1),
		"other role":      strings.Replace(schemaPreview, "preview", "test", 1),
		"preview intent":  `{"intent_id":"` + fixtureID + `",` + schemaPreview[1:],
		"preview target":  `{"target_url":"https://live.example.org",` + schemaPreview[1:],
		"no live target":  schemaDeploy + `,"branch":"main","environment":"live"}`,
		"null intent":     `{"intent_id":null,` + schemaLive[1:],
		"invalid intent":  strings.Replace(schemaOnce, fixtureID, "bad", 1),
		"oversized":       strings.Repeat(" ", maxStdinBytes) + schemaStatus,
	} {
		if _, ok := validateTaskRequest([]byte(raw), false); ok {
			t.Errorf("accepted %s", name)
		}
	}
	for _, target := range []string{"http://localhost", "https://user@host", "https://host/path",
		"https://host?query", "https://host#fragment", "https://host:70000", "https://HOST"} {
		raw := strings.Replace(schemaLive, "https://live.example.org", target, 1)
		if _, ok := validateTaskRequest([]byte(raw), false); ok {
			t.Error("accepted invalid live target")
		}
	}
	for name, raw := range map[string]string{
		"bad grant":      strings.Replace(schemaConfirm, fixtureID, "bad", 1),
		"bad upload":     strings.Replace(schemaConfirm, "0cec", "0CEC", 1),
		"missing upload": strings.Replace(schemaConfirm, schemaUpload+",", "", 1),
		"bad repository": strings.Replace(schemaConfirm, "example", "example/other", 1),
		"old field":      strings.Replace(schemaConfirm, "upload_id", "deploy_id", 1),
		"extra field":    `{"task":"deploy",` + schemaConfirm[1:],
		"duplicate":      `{` + schemaUpload + `,` + schemaConfirm[1:],
	} {
		if _, ok := validateTaskRequest([]byte(raw), true); ok {
			t.Errorf("accepted confirmation with %s", name)
		}
	}
	for _, confirm := range []bool{false, true} {
		body, branch := schemaPreview, "feature-1"
		if confirm {
			body, branch = schemaConfirm, "main"
		}
		for _, bad := range []string{"", "live", "a-", "1a", "Upper", "a/b", strings.Repeat("a", 33)} {
			if _, ok := validateTaskRequest([]byte(strings.Replace(body, branch, bad, 1)), confirm); ok {
				t.Error("accepted invalid branch")
			}
		}
		for _, bad := range []string{"", "abc123", strings.Repeat("0", 64), strings.ToUpper(schemaOID)} {
			if _, ok := validateTaskRequest([]byte(strings.Replace(body, schemaOID, bad, 1)), confirm); ok {
				t.Error("accepted invalid revision")
			}
		}
	}
}

func TestTaskReplySchema(t *testing.T) {
	now := time.Unix(1800000000, 900000000)
	const valid = `{"token":"opaque-token","grant_id":"` + fixtureID + `","expires_at":1800000030}`
	for _, tc := range []struct {
		expiry string
		max    time.Duration
		valid  bool
	}{
		{"1800000000", 30 * time.Second, false},
		{"1800000001", 30 * time.Second, true},
		{"1800000030", 30 * time.Second, true},
		{"1800000031", 30 * time.Second, false},
		{"1800000001", 600 * time.Second, true},
		{"1800000600", 600 * time.Second, true},
		{"1800000601", 600 * time.Second, false},
		{"9223372036854775807", 600 * time.Second, false},
		{"1800000030.0", 30 * time.Second, false},
		{"180000003e1", 30 * time.Second, false},
		{`"1800000030"`, 30 * time.Second, false},
		{"null", 30 * time.Second, false},
	} {
		raw := strings.Replace(valid, "1800000030", tc.expiry, 1)
		reply, ok := parseTaskReply([]byte(raw), now, tc.max)
		if ok != tc.valid {
			t.Errorf("unexpected validity for expiry %s with limit %v", tc.expiry, tc.max)
		}
		if ok {
			encoded, err := json.Marshal(reply)
			if err != nil || string(encoded) != raw {
				t.Error("task reply did not round-trip")
			}
		} else if reply != (taskReply{}) {
			t.Error("failed parse returned a partial reply")
		}
	}
	for _, raw := range []string{
		"", valid + "{}", valid + "x", strings.Repeat(" ", maxResponseBytes) + valid,
		`{"to\u006ben":"other",` + valid[1:], `{"extra":true,` + valid[1:],
		strings.Replace(valid, "token", "TOKEN", 1),
		strings.Replace(valid, `"token":"opaque-token",`, "", 1),
		strings.Replace(valid, fixtureID, strings.ToUpper(fixtureID), 1),
		strings.Replace(valid, `"opaque-token"`, "null", 1),
	} {
		if reply, ok := parseTaskReply([]byte(raw), now, 30*time.Second); ok || reply != (taskReply{}) {
			t.Error("returned data from an invalid task reply")
		}
	}
	for _, token := range []string{"", "a b", `a\nb`, `\u007f`, "é", strings.Repeat("x", 4097),
		"gitat_example", "gitr_example", "gitk_example", "gitd_example", "sess_example"} {
		raw := strings.Replace(valid, "opaque-token", token, 1)
		if reply, ok := parseTaskReply([]byte(raw), now, 30*time.Second); ok || reply != (taskReply{}) {
			t.Error("returned an invalid token")
		}
	}
}
