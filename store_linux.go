package main

import (
	"encoding/json"
	"os"

	"github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

type secretServiceStore struct{}

func newDefaultStore(func(string) string) Store { return secretServiceStore{} }

var errKeyring = &CredentialError{Message: "OS keyring operation failed"}

// Secret Service's shared D-Bus client will run dbus-launch if discovery
// fails. Allow discovery of an existing session, but never start a private
// bus (and potentially a different keyring) for a headless Git process.
func haveSessionAddress() bool {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" && addr != "autolaunch:" {
		return true
	}
	conn, err := dbus.SessionBusPrivateNoAutoStartup()
	if err != nil {
		return false
	}
	// Successful discovery exported DBUS_SESSION_BUS_ADDRESS for the client.
	conn.Close()
	return true
}

// Check the collection before searching: a locked or unavailable keyring must
// not look like a cache miss and start a sign-in that we cannot persist.
func unlockedCollection() (*ss.SecretService, dbus.BusObject, error) {
	if !haveSessionAddress() {
		return nil, nil, errKeyring
	}
	svc, err := ss.NewSecretService()
	if err != nil {
		return nil, nil, errKeyring
	}
	collection := svc.Object("org.freedesktop.secrets", "/org/freedesktop/secrets/aliases/default")
	var locked bool
	if err := collection.StoreProperty("org.freedesktop.Secret.Collection.Locked", &locked); err != nil || locked {
		return nil, nil, errKeyring
	}
	return svc, collection, nil
}

func credentialAttributes(origin string) map[string]string {
	return map[string]string{"service": keychainService, "origin": origin}
}

func (secretServiceStore) Lookup(origin string) (*Record, error) {
	svc, collection, err := unlockedCollection()
	if err != nil {
		return nil, err
	}
	items, err := svc.SearchItems(collection, credentialAttributes(origin))
	if err != nil {
		return nil, errKeyring
	}
	if len(items) == 0 {
		return nil, nil
	}
	session, err := svc.OpenSession()
	if err != nil {
		return nil, errKeyring
	}
	defer svc.Close(session)
	secret, err := svc.GetSecret(items[0], session.Path())
	if err != nil {
		return nil, errKeyring
	}
	return parseRecordJSON(secret.Value)
}

func (secretServiceStore) Save(origin string, rec *Record) error {
	if !isValidRecord(rec) {
		return &CredentialError{Message: "invalid credential payload"}
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return &CredentialError{Message: "invalid credential payload"}
	}
	svc, collection, err := unlockedCollection()
	if err != nil {
		return err
	}
	session, err := svc.OpenSession()
	if err != nil {
		return errKeyring
	}
	defer svc.Close(session)
	secret := ss.Secret{Session: session.Path(), Value: payload, ContentType: "application/json"}
	if err := svc.CreateItem(collection, keychainService+" ("+origin+")", credentialAttributes(origin), secret); err != nil {
		return errKeyring
	}
	return nil
}

func (secretServiceStore) Delete(origin string) error {
	svc, collection, err := unlockedCollection()
	if err != nil {
		return err
	}
	items, err := svc.SearchItems(collection, credentialAttributes(origin))
	if err != nil {
		return errKeyring
	}
	for _, item := range items {
		if err := svc.Delete(item); err != nil {
			return errKeyring
		}
	}
	return nil
}
