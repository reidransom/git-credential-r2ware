package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var taskBranch = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$`)

func validTaskRevision(repo, branch, revision string) bool {
	return publishRepo.MatchString(repo) && branch != "live" && taskBranch.MatchString(branch) &&
		publishOID.MatchString(revision) && strings.Trim(revision, "0") != ""
}

func validateTaskRequest(raw []byte, confirm bool) (time.Duration, bool) {
	if len(raw) > maxStdinBytes {
		return 0, false
	}
	var repo, branch, revision, upload string
	fields := map[string]any{"repository_path": &repo, "branch": &branch, "revision": &revision}
	if confirm {
		var grant string
		fields["grant_id"], fields["upload_id"] = &grant, &upload
		return 0, publishObject(raw, fields) && validTaskRevision(repo, branch, revision) &&
			publishID.MatchString(grant) && publishID.MatchString(upload)
	}

	// Select the schema first. Only publishObject checks exact, unique keys.
	// Presence of an optional key (even null) requires a valid UUID.
	var shape map[string]string
	if json.Unmarshal(raw, &shape) != nil {
		return 0, false
	}
	var task, environment, target, intent string
	switch shape["task"] {
	case "remote-status":
		status := map[string]any{"task": &task, "repository_path": &repo}
		_, inspect := shape["upload_id"]
		if inspect {
			status["upload_id"] = &upload
		}
		return 30 * time.Second, publishObject(raw, status) && publishRepo.MatchString(repo) &&
			(!inspect || publishID.MatchString(upload))
	case "deploy":
		fields["task"], fields["environment"] = &task, &environment
		_, once := shape["intent_id"]
		if shape["environment"] == "live" {
			fields["target_url"] = &target
			if once {
				fields["intent_id"] = &intent
			}
		}
		if !publishObject(raw, fields) || !validTaskRevision(repo, branch, revision) {
			return 0, false
		}
		if environment == "preview" {
			return 600 * time.Second, branch != "main"
		}
		live, err := parseOrigin(target, false)
		return 600 * time.Second, environment == "live" && branch == "main" &&
			err == nil && live.scheme == "https" && live.url == target &&
			(!once || publishID.MatchString(intent))
	default:
		return 0, false
	}
}

type taskReply struct {
	Token     string `json:"token"`
	GrantID   string `json:"grant_id"`
	ExpiresAt int64  `json:"expires_at"`
}

func parseTaskReply(raw []byte, now time.Time, maxLifetime time.Duration) (taskReply, bool) {
	var reply taskReply
	if len(raw) > maxResponseBytes || !publishObject(raw, map[string]any{
		"token": &reply.Token, "grant_id": &reply.GrantID, "expires_at": &reply.ExpiresAt,
	}) || !publishID.MatchString(reply.GrantID) || !validTaskToken(reply.Token) ||
		reply.ExpiresAt <= now.Unix() || reply.ExpiresAt > now.Add(maxLifetime).Unix() {
		return taskReply{}, false
	}
	return reply, true
}

func validTaskToken(token string) bool {
	if len(token) > 4096 || !isValidToken(token) || strings.Contains(token, " ") {
		return false
	}
	// Keep the task bearer opaque, but never emit a Dash Git credential.
	for _, prefix := range []string{"gitat_", "gitr_", "gitk_", "gitd_", "sess_"} {
		if strings.HasPrefix(token, prefix) {
			return false
		}
	}
	return true
}
