package main

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	gitUsername          = "r2ware"
	defaultHTTPTimeout   = 15 * time.Second
	defaultPollInterval  = 1 * time.Second
	defaultDeviceTimeout = 10 * time.Minute
	maxStdinBytes        = 64 * 1024
	maxResponseBytes     = 64 * 1024
)

type parsedOrigin struct {
	scheme string
	host   string
	url    string
}

type credentialFields struct {
	protocol    string
	host        string
	username    string
	password    string
	hasPassword bool
}

// Helper coordinates Git credential protocol parsing, origin validation,
// r2ware /auth/git/* API calls, browser approval, and OS keyring persistence.
type Helper struct {
	Store         Store
	Browser       Browser
	HTTPClient    *http.Client
	Getenv        func(string) string
	Now           func() time.Time
	Sleep         func(time.Duration)
	PollInterval  time.Duration
	DeviceTimeout time.Duration
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
}

func (h *Helper) run(args []string) int {
	if len(args) == 0 {
		return 0
	}
	var err error
	switch args[0] {
	case "--help", "-h":
		_, err = fmt.Fprintln(h.stdout(), `Usage: git-credential-r2ware <command>
  sign-in --json <origin>    Start or reuse an account session
  whoami [--json] [origin]   Verify the signed-in account
  sign-out [origin]          Remove the local session
  get | store | erase        Git credential protocol
  hosting-token <origin>     Private pFly use only; stdout contains a secret`)
	case "sign-in":
		err = h.signIn(args[1:])
	case "sign-out":
		err = h.signOut(args[1:])
	case "whoami":
		err = h.whoami(args[1:])
	case "hosting-token":
		err = h.hostingToken(args[1:])
	case "get", "store", "erase":
		if len(args) != 1 {
			return 0
		}
		err = h.handle(args[0])
	default:
		// Ignore unknown single-word Git protocol operations. An unsupported
		// client command must not look like a successful empty response.
		if len(args) == 1 {
			return 0
		}
		err = &CredentialError{Message: "unknown command"}
	}
	if err != nil {
		var credErr *CredentialError
		if errors.As(err, &credErr) {
			fmt.Fprintf(h.stderr(), "r2ware: %s\n", credErr.Message)
		} else {
			fmt.Fprintln(h.stderr(), "r2ware: unable to complete Git credential request")
		}
		return 1
	}
	return 0
}

func (h *Helper) signOut(args []string) error {
	if len(args) > 1 {
		return &CredentialError{Message: "usage: git-credential-r2ware sign-out [origin]"}
	}
	origin, err := h.commandOrigin(args)
	if err != nil {
		return err
	}
	return h.handleErase(origin.url, credentialFields{})
}

// commandOrigin resolves an optional positional origin for non-Git commands.
func (h *Helper) commandOrigin(positional []string) (parsedOrigin, error) {
	if len(positional) != 0 {
		return parseOrigin(positional[0], true)
	}
	raw := h.getenv("R2WARE_GIT_ORIGIN")
	if raw == "" {
		raw = "https://r2ware.dev"
	}
	return parseOrigin(raw, true)
}

func (h *Helper) whoami(args []string) error {
	var positional []string
	jsonOutput := false
	for i, arg := range args {
		switch {
		case arg == "--json" && !jsonOutput:
			jsonOutput = true
		case !strings.HasPrefix(arg, "-") && positional == nil:
			positional = args[i : i+1]
		default:
			return &CredentialError{Message: "usage: git-credential-r2ware whoami [--json] [origin]"}
		}
	}
	origin, err := h.commandOrigin(positional)
	if err != nil {
		return err
	}
	rec, err := h.verifiedIdentity(origin.url)
	if err != nil {
		return err
	}
	live := WhoamiResult{Origin: origin.url, Name: rec.Name, Email: rec.Email}
	if jsonOutput {
		err = json.NewEncoder(h.stdout()).Encode(live)
	} else {
		_, err = fmt.Fprintf(h.stdout(), "Origin: %s\nName: %s\nEmail: %s\n", live.Origin, live.Name, live.Email)
	}
	if err != nil {
		return &CredentialError{Message: "unable to write Git credential output"}
	}
	return nil
}

// Private pFly response. Never default to another origin or start a login.
func (h *Helper) hostingToken(args []string) error {
	if len(args) != 1 {
		return &CredentialError{Message: "usage: git-credential-r2ware hosting-token <origin>"}
	}
	origin, err := parseOrigin(args[0], false)
	if err != nil {
		return err
	}
	rec, err := h.verifiedIdentity(origin.url)
	if errors.Is(err, errSessionInvalid) {
		return errSignedOut
	}
	if err != nil {
		return err
	}
	if rec.ExpiresAt <= h.now().Unix() {
		return &CredentialError{Message: "server returned an expired credential"}
	}
	return json.NewEncoder(h.stdout()).Encode(struct {
		WhoamiResult
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}{
		WhoamiResult: WhoamiResult{Origin: origin.url, Name: rec.Name, Email: rec.Email},
		Token: rec.HostingToken, ExpiresAt: rec.ExpiresAt,
	})
}

func (h *Helper) verifiedIdentity(origin string) (*Record, error) {
	rec, err := h.lookupSnapshot(origin)
	if err != nil {
		return nil, err
	}
	if rec == nil || isLegacyRecord(rec) {
		return nil, errSignedOut
	}
	if !isValidRecord(rec) {
		return nil, &CredentialError{Message: "invalid stored Git credential"}
	}

	refresh := rec.ExpiresAt <= h.now().Unix()
	for {
		if refresh {
			rec, err = h.refreshRecord(origin, rec)
			if err != nil {
				return nil, err
			}
		}
		status, body, err := h.getJSONBearer(origin+"/auth/git/whoami", rec.AccessToken)
		if err != nil {
			return nil, err
		}
		switch status {
		case http.StatusUnauthorized:
			if refresh {
				return nil, h.invalidateSession(origin, rec)
			}
			refresh = true
		case http.StatusOK:
			live, err := parseWhoamiJSON(origin, body)
			if err != nil {
				return nil, err
			}
			if rec.Email != "" && rec.Email != live.Email {
				return nil, errSessionChanged
			}
			for _, secret := range []string{rec.AccessToken, rec.HostingToken, rec.RefreshToken, rec.SessionID} {
				if strings.Contains(live.Name, secret) || strings.Contains(live.Email, secret) {
					return nil, &CredentialError{Message: "invalid Git account identity"}
				}
			}
			err = h.withRecord(origin, func(current *Record) error {
				if current == nil {
					return errSignedOut
				}
				unchanged := *current == *rec
				rec.Name, rec.Email = live.Name, live.Email
				if *current == *rec {
					// Another verifier may already have cached this identity.
					return nil
				}
				if !unchanged {
					return errSessionChanged
				}
				return h.Store.Save(origin, rec)
			})
			if err != nil {
				return nil, err
			}
			return rec, nil
		default:
			return nil, &CredentialError{Message: "unable to verify Git account"}
		}
	}
}

func (h *Helper) handle(action string) error {
	fields, err := parseCredentialFields(h.stdin())
	if err != nil {
		return err
	}
	origin, matched, err := resolveOrigin(h.getenv("R2WARE_GIT_ORIGIN"), fields)
	if err != nil {
		return err
	}
	if !matched {
		return nil
	}
	if fields.username != "" && fields.username != gitUsername {
		return nil
	}

	switch action {
	case "store":
		// Intentional no-op: never replace a refreshable session with a static password.
		return nil
	case "erase":
		return h.handleErase(origin.url, fields)
	case "get":
		return h.handleGet(origin.url)
	default:
		return nil
	}
}

// Interactive callers get a receipt only. The Git credential protocol is
// reserved for Git itself, even when an interactive caller initiates login.
func (h *Helper) signIn(args []string) error {
	if len(args) != 2 || args[0] != "--json" {
		return &CredentialError{Message: "usage: git-credential-r2ware sign-in --json <origin>"}
	}
	origin, err := h.commandOrigin(args[1:])
	if err != nil {
		return err
	}
	if _, err := h.loginRecord(origin.url); err != nil {
		return err
	}
	_, err = fmt.Fprintln(h.stdout(), `{"signed_in":true}`)
	return err
}

func (h *Helper) handleGet(origin string) error {
	rec, err := h.loginRecord(origin)
	if err != nil {
		return err
	}
	return h.writeCredential(rec)
}

func (h *Helper) loginRecord(origin string) (*Record, error) {
	rec, err := h.lookupSnapshot(origin)
	if err != nil {
		return nil, err
	}
	// Independent device approvals race only when committing their results.
	if rec == nil || isLegacyRecord(rec) {
		next, err := h.deviceLogin(origin)
		if err != nil {
			return nil, err
		}
		if err := h.saveFreshRecord(origin, rec, next); err != nil {
			return nil, err
		}
		return next, nil
	} else if !isValidRecord(rec) {
		return nil, &CredentialError{Message: "invalid stored Git credential"}
	} else if rec.ExpiresAt <= h.now().Unix() {
		return h.refreshRecord(origin, rec)
	}
	return rec, nil
}

func (h *Helper) handleErase(origin string, fields credentialFields) error {
	return withKeyringLock(origin, func() error {
		if !fields.hasPassword {
			return h.Store.Delete(origin)
		}
		rec, err := h.Store.Lookup(origin)
		if err != nil {
			return err
		}
		if rec == nil {
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(fields.password), []byte(rec.AccessToken)) != 1 {
			return nil
		}
		// Keep the refresh token if the rejected access token already expired.
		if rec.ExpiresAt <= h.now().Unix() {
			return nil
		}
		return h.Store.Delete(origin)
	})
}

func (h *Helper) deviceLogin(origin string) (*Record, error) {
	status, body, err := h.postJSON(origin+"/auth/git/device", map[string]any{})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return nil, &CredentialError{Message: "failed to start Git sign-in"}
	}
	deviceCode, userCode, err := parseDeviceJSON(body)
	if err != nil {
		return nil, err
	}

	approvalURL := origin + "/auth/git/approve#" + userCode
	fmt.Fprintf(
		h.stderr(),
		"Approve this Git sign-in in your browser using code: %s\n%s\n",
		userCode,
		approvalURL,
	)

	if h.getenv("R2WARE_GIT_NO_BROWSER") != "1" {
		if err := h.Browser.Open(approvalURL); err != nil {
			return nil, err
		}
	}

	deadline := h.now().Add(h.deviceTimeout())
	interval := h.pollInterval()
	for {
		status, body, err = h.postJSON(origin+"/auth/git/token", map[string]string{
			"device_code": deviceCode,
		})
		if err != nil {
			return nil, err
		}
		if status == http.StatusOK {
			return parseRecordJSON(body)
		}
		if status != http.StatusAccepted {
			return nil, &CredentialError{Message: "Git sign-in was not approved"}
		}
		if !h.now().Before(deadline) {
			return nil, &CredentialError{Message: "Git sign-in timed out"}
		}
		h.sleep(interval)
		if !h.now().Before(deadline) {
			return nil, &CredentialError{Message: "Git sign-in timed out"}
		}
	}
}

func (h *Helper) refreshRecord(origin string, previous *Record) (*Record, error) {
	// Dash invalidates the previous pair on rotation. Serialize the exchange
	// through its commit, but leave the keyring available during the request.
	release, err := lockOrigin(origin, "refresh-")
	if err != nil {
		return nil, err
	}
	defer release()

	existing, err := h.lookupSnapshot(origin)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, errSignedOut
	}
	if !isValidRecord(existing) || !previous.sameSignIn(existing.SessionID, existing.RefreshToken, existing.Email) {
		return nil, errSessionChanged
	}
	// An overlapping 401 can arrive after another helper has already saved
	// a fresh pair. An unexpired but rejected access token isn't a rotation.
	if existing.AccessToken != previous.AccessToken && existing.ExpiresAt > h.now().Unix() {
		return existing, nil
	}

	status, body, err := h.postJSON(origin+"/auth/git/refresh", map[string]string{
		"refresh_token": existing.RefreshToken,
	})
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized {
		return nil, h.invalidateSession(origin, existing)
	}
	if status != http.StatusOK {
		return nil, &CredentialError{Message: "Git credential refresh failed"}
	}
	next, err := parseAccessJSON(body, existing)
	if err != nil {
		return nil, err
	}
	if err := h.saveFreshRecord(origin, existing, next); err != nil {
		return nil, err
	}
	return next, nil
}

func (h *Helper) postJSON(endpoint string, payload any) (int, []byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, &CredentialError{Message: "unable to encode Git credential request"}
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, &CredentialError{Message: "unable to build Git credential request"}
	}
	req.Header.Set("Content-Type", "application/json")
	return h.sendJSON(req)
}

func (h *Helper) getJSONBearer(endpoint, bearerToken string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, &CredentialError{Message: "unable to build Git credential request"}
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	return h.sendJSON(req)
}

func (h *Helper) sendJSON(req *http.Request) (int, []byte, error) {
	client, err := h.httpClient()
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, &CredentialError{Message: "unable to reach Git authentication server"}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, &CredentialError{Message: "unable to read Git authentication response"}
	}
	if len(body) > maxResponseBytes {
		return 0, nil, &CredentialError{Message: "Git authentication response too large"}
	}
	return resp.StatusCode, body, nil
}

func (h *Helper) httpClient() (*http.Client, error) {
	if h.HTTPClient != nil {
		// Apply the same redirect policy to an injected TLS client without
		// mutating a client that another caller may share.
		client := *h.HTTPClient
		client.CheckRedirect = rejectRedirect
		return &client, nil
	}
	client, err := newDirectHTTPClient(h.getenv("R2WARE_GIT_CA_FILE"))
	if err != nil {
		return nil, err
	}
	h.HTTPClient = client
	return client, nil
}

func newDirectHTTPClient(caFile string) (*http.Client, error) {
	var rootCAs *x509.CertPool
	caFile = strings.TrimSpace(caFile)
	if caFile != "" {
		pool, err := loadRootCAFile(caFile)
		if err != nil {
			return nil, &CredentialError{Message: "unable to load CA certificate file"}
		}
		rootCAs = pool
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: defaultHTTPTimeout}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		},
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       defaultHTTPTimeout,
		CheckRedirect: rejectRedirect,
	}, nil
}

func rejectRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func loadRootCAFile(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("no valid PEM certificates found")
	}
	return pool, nil
}

func (h *Helper) writeCredential(rec *Record) error {
	_, err := fmt.Fprintf(
		h.stdout(),
		"username=%s\npassword=%s\npassword_expiry_utc=%d\n",
		gitUsername,
		rec.AccessToken,
		rec.ExpiresAt,
	)
	if err != nil {
		return &CredentialError{Message: "unable to write Git credential output"}
	}
	return nil
}

func (h *Helper) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}
	return os.Getenv(key)
}

func (h *Helper) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Helper) sleep(d time.Duration) {
	if h.Sleep != nil {
		h.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (h *Helper) pollInterval() time.Duration {
	if h.PollInterval > 0 {
		return h.PollInterval
	}
	return defaultPollInterval
}

func (h *Helper) deviceTimeout() time.Duration {
	if h.DeviceTimeout > 0 {
		return h.DeviceTimeout
	}
	return defaultDeviceTimeout
}

func (h *Helper) stdin() io.Reader {
	if h.Stdin != nil {
		return h.Stdin
	}
	return os.Stdin
}

func (h *Helper) stdout() io.Writer {
	if h.Stdout != nil {
		return h.Stdout
	}
	return os.Stdout
}

func (h *Helper) stderr() io.Writer {
	if h.Stderr != nil {
		return h.Stderr
	}
	return os.Stderr
}

func parseCredentialFields(r io.Reader) (credentialFields, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxStdinBytes+1))
	if err != nil {
		return credentialFields{}, &CredentialError{Message: "unable to read Git credential request"}
	}
	if len(raw) > maxStdinBytes {
		return credentialFields{}, &CredentialError{Message: "invalid Git credential request"}
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return credentialFields{}, &CredentialError{Message: "invalid Git credential request"}
	}

	var out credentialFields
	seen := make(map[string]bool, 4)
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		// Split produces a trailing empty element after the final newline.
		if i == len(lines)-1 && line == "" {
			break
		}
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			break
		}
		key, value, found := strings.Cut(line, "=")
		if !found || key == "" {
			return credentialFields{}, &CredentialError{Message: "invalid Git credential request"}
		}
		switch key {
		case "protocol", "host", "username", "password":
			if seen[key] {
				return credentialFields{}, &CredentialError{Message: "ambiguous Git credential request"}
			}
			seen[key] = true
			switch key {
			case "protocol":
				out.protocol = value
			case "host":
				out.host = value
			case "username":
				out.username = value
			case "password":
				out.password = value
				out.hasPassword = true
			}
		}
	}
	return out, nil
}

func resolveOrigin(pinnedEnv string, fields credentialFields) (parsedOrigin, bool, error) {
	if pinnedEnv != "" {
		pinned, err := parseOrigin(pinnedEnv, true)
		if err != nil {
			return parsedOrigin{}, false, err
		}
		if !isASCII(fields.host) || strings.ToLower(fields.host) != pinned.host || fields.protocol != pinned.scheme {
			return parsedOrigin{}, false, nil
		}
		return pinned, true, nil
	}

	if fields.protocol == "" || fields.host == "" {
		return parsedOrigin{}, false, &CredentialError{Message: "invalid Git credential origin"}
	}
	if strings.ContainsAny(fields.host, "/\\@?#") {
		return parsedOrigin{}, false, &CredentialError{Message: "invalid Git credential origin"}
	}
	origin, err := parseOrigin(fields.protocol+"://"+fields.host, false)
	if err != nil {
		return parsedOrigin{}, false, err
	}
	return origin, true, nil
}

func parseOrigin(raw string, allowTrailingSlash bool) (parsedOrigin, error) {
	if raw == "" || !isASCII(raw) || strings.ContainsAny(raw, " \t\r\n\\@?#") {
		return parsedOrigin{}, &CredentialError{Message: "invalid Git origin"}
	}
	trimmed := raw
	if allowTrailingSlash {
		trimmed = strings.TrimSuffix(raw, "/")
	}
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		return parsedOrigin{}, &CredentialError{Message: "origin requires HTTPS except on loopback"}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return parsedOrigin{}, &CredentialError{Message: "invalid Git origin"}
	}
	if (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil ||
		u.Opaque != "" ||
		u.Path != "" ||
		u.RawPath != "" ||
		u.RawQuery != "" ||
		u.ForceQuery ||
		u.Fragment != "" ||
		u.Host == "" {
		return parsedOrigin{}, &CredentialError{Message: "invalid Git origin"}
	}
	if trimmed != u.Scheme+"://"+u.Host {
		return parsedOrigin{}, &CredentialError{Message: "invalid Git origin"}
	}
	hostname, err := validateHostPort(u.Host)
	if err != nil {
		return parsedOrigin{}, &CredentialError{Message: "invalid Git origin"}
	}
	if u.Scheme == "http" && !isLoopbackHost(hostname) {
		return parsedOrigin{}, &CredentialError{Message: "origin requires HTTPS except on loopback"}
	}
	normalizedHost := strings.ToLower(u.Host)
	return parsedOrigin{
		scheme: u.Scheme,
		host:   normalizedHost,
		url:    u.Scheme + "://" + normalizedHost,
	}, nil
}

func validateHostPort(hostPort string) (string, error) {
	var host, port string
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			host = hostPort[1 : len(hostPort)-1]
		} else {
			var err error
			host, port, err = net.SplitHostPort(hostPort)
			if err != nil || port == "" {
				return "", errors.New("invalid bracketed host")
			}
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", errors.New("invalid IPv6 host")
		}
	} else if strings.Contains(hostPort, ":") {
		var err error
		host, port, err = net.SplitHostPort(hostPort)
		if err != nil || port == "" {
			return "", errors.New("invalid host:port")
		}
		if !isValidDNSOrIPv4(host) {
			return "", errors.New("invalid host")
		}
	} else {
		host = hostPort
		if !isValidDNSOrIPv4(host) {
			return "", errors.New("invalid host")
		}
	}
	if port != "" && !isValidPort(port) {
		return "", errors.New("invalid port")
	}
	return strings.ToLower(host), nil
}

func isValidDNSOrIPv4(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isValidPort(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(raw)
	return err == nil && n >= 1 && n <= 65535
}

func isLoopbackHost(hostname string) bool {
	if hostname == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(hostname)
	return err == nil && addr.Zone() == "" && addr.IsLoopback()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}
