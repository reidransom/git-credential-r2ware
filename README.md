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

## Build

```sh
mise run test
mise run build
```

