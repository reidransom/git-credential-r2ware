package main

import "encoding/json"

// CRED_MAX_CREDENTIAL_BLOB_SIZE (wincred.h) is in bytes, not characters.
const maxWindowsCredentialBlob = 5 * 512

func marshalWindowsBlob(rec *Record) ([]byte, error) {
	for {
		blob, err := json.Marshal(rec)
		if err != nil {
			return nil, &CredentialError{Message: "invalid credential payload"}
		}
		if len(blob) <= maxWindowsCredentialBlob {
			return blob, nil
		}
		if rec.Name == "" && rec.Email == "" && rec.Scope == "" {
			return nil, &CredentialError{Message: "credential is too large for Windows Credential Manager"}
		}
		core := *rec
		core.Name, core.Email, core.Scope = "", "", ""
		rec = &core
	}
}
