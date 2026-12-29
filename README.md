# git-credential-r2ware

Git credential helper for r2ware Git gateways (`/auth/git/*` device flow + OS keyring storage).

The helper stores sessions in macOS Keychain, Windows Credential Manager, or the
unlocked default Secret Service keyring on a Linux user session D-Bus. On a
headless machine, set `R2WARE_GIT_NO_BROWSER=1` and open the printed approval URL
on another device. The helper still needs the keyring; there is no file fallback.

## Install & Configure

Install the latest prebuilt release with mise:

```sh
mise use -g github:reidransom/git-credential-r2ware
```

AMD64 defaults to the baseline (v1); the `amd64-v2` and `amd64-v3` downloads are
opt-in for compatible CPUs. For a manual install, put the raw binary on `PATH`
as `git-credential-r2ware` (`git-credential-r2ware.exe` on Windows). Releases
also include ARM64 on all three systems and Linux ARMv5/v6/v7 and RISC-V 64.
CI exercises the installed Linux AMD64 helper. Other targets are cross-built
and verified but not run in CI.

With mise active in your shell, configure Git:

```sh
git config --global credential.https://r2ware.dev.helper r2ware
```

Clone a repository to trigger one-time browser device approval:

```sh
git clone https://r2ware.dev/git/<site-slug>.git
```

An interactive client such as pFly can run
`git-credential-r2ware sign-in --json https://r2ware.dev` to start the same
sign-in flow without receiving the Git credential. On success stdout contains
only `{"signed_in":true}`. Reserve the Git credential protocol for Git.

Sign-in is for one account. After upgrading from a scoped session, sign in
again in the browser. The helper never refreshes an old session into hosting
access. Use `git-credential-r2ware whoami [--json] [origin]` to verify the
account's origin, name and email without printing credentials.

The private pFly command `git-credential-r2ware hosting-token <origin>`
verifies the account and refreshes expired credentials without prompting.
It requires the exact Dash origin. Signed-out or legacy sessions exit with
`r2ware: not signed in` on stderr. Capture stdout privately: it contains
`origin`, `name`, `email`, `token` and `expires_at` (Unix seconds). Only use
the token for Dash hosting requests and the trusted Takeoff client. Never
pass it to Git, website tasks, builds, arguments, logs or files.

To remove the cached session from the OS keyring, sign out locally.

```sh
git-credential-r2ware sign-out
```

## Approve a live publication

After the user confirms the destination and revision, a client can request
approval using the existing Git session for that origin.

```sh
git-credential-r2ware approve-publish --json https://r2ware.dev <<'JSON'
{"repository_path":"/git/example.git","target_branch":"main","old_oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","new_oid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","target_url":"https://live.example.org"}
JSON
```

Use full, nonzero lowercase SHA-1 or SHA-256 IDs of matching length. Equal IDs
request deployment of the current tip. The server checks the session and plan.
A publish session returns `{"mode":"publish"}`. A preview session requires
browser review and returns `{"mode":"once","intent_id":"…"}` on approval.
The intent ID applies to that publication only. The helper keeps the session
scope unchanged and never returns a Git credential from this command.

Set `R2WARE_GIT_NO_BROWSER=1` to read the review link on stderr and open it on
another device. Keep these instructions out of logs. On cancellation, denial,
expiry or sign-out, the command exits unsuccessfully. Request fresh approval
before trying again.

## Task credentials for pFly

The two task commands read one JSON object on stdin and require a signed-in
session for the exact HTTPS origin. They can refresh the access token of that
session. Neither command starts a browser or device login. A session change
aborts the request.

Call `git-credential-r2ware task-token --json https://r2ware.dev` with a
status request to obtain up to 30 seconds of read access. Omit `upload_id`
for an ordinary status check. Include the original UUID to inspect a specific
deployment after a lost reply, even if the deploy grant has expired.

```json
{"task":"remote-status","repository_path":"/git/example.git","upload_id":"7ce8d243-dbad-4e16-85ba-4c0ff94527f9"}
```

For a deployment, verify the pushed revision before exchanging credentials.
A preview uses a non-main branch, `"environment":"preview"` and no live
URL or approval ID. A live request looks like this.

```json
{"task":"deploy","repository_path":"/git/example.git","branch":"main","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","environment":"live","target_url":"https://live.example.org"}
```

For one-time approval, add `intent_id` from the approved review. Dash spends
that approval when it issues the grant. A new attempt needs fresh approval,
including after a failed build or a lost issuance response.

Capture stdout privately. It contains exactly `token`, `grant_id` and
`expires_at` (Unix seconds). A deploy grant lasts at most ten minutes and
ends by the approval deadline. Keep the token in memory and pass it only to
the credentialed tasks. Keep it out of builds, arguments, logs and files.

After uploading, verify the checkout and remote tip again. Send
`git-credential-r2ware confirm-task --json https://r2ware.dev` the grant
identifier, unchanged transfer UUID and original revision details.

```json
{"grant_id":"bf185fee-3ce4-4b63-b76f-bafd4963cb0c","upload_id":"7ce8d243-dbad-4e16-85ba-4c0ff94527f9","repository_path":"/git/example.git","branch":"main","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
```

Successful confirmation exits zero with empty stdout. Only then may the
caller finalize the upload. Never replay an uncertain exchange or confirmation.
Check the outcome with a fresh read grant when the upload UUID is known.

## Build

```sh
mise run test
mise run build
```

