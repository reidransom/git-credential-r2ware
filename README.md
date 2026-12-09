# git-credential-r2ware

Git credential helper for r2ware Git gateways (`/auth/git/*` device flow + OS keyring storage).

Supports macOS Keychain on Apple silicon and Intel Macs.

## Build

```sh
mise run test
mise run build
```

## Install & Configure (macOS)

Place `git-credential-r2ware` on your `PATH` (for example `~/.local/bin/git-credential-r2ware`, `chmod 755`), then configure Git for your origin:

```sh
git config --global --unset-all credential.https://r2ware.dev.helper 2>/dev/null || true
git config --global --add credential.https://r2ware.dev.helper ""
git config --global --add credential.https://r2ware.dev.helper r2ware
```

Clone a repository to trigger one-time browser device approval:

```sh
git clone https://r2ware.dev/git/<site-slug>.git
```

Sign out locally (remove cached session from Keychain):

```sh
printf 'protocol=https\nhost=r2ware.dev\n\n' | git-credential-r2ware erase
```
