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

Sign out locally (remove the cached session from the OS keyring):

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

## Build

```sh
mise run test
mise run build
```

