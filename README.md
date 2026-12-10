# git-credential-r2ware

Git credential helper for r2ware Git gateways (`/auth/git/*` device flow + OS keyring storage).

Supports macOS Keychain on Apple silicon and Intel Macs. On Linux, the helper
requires a user session D-Bus and an unlocked default Secret Service keyring.
Set `R2WARE_GIT_NO_BROWSER=1` to print the approval URL without launching
`xdg-open`. Manual approval still requires the keyring; there is no file fallback.

## Install & Configure (macOS)

Install the latest prebuilt release with mise (Apple silicon or Intel):

```sh
mise use -g github:reidransom/git-credential-r2ware
```

With mise active in your shell, configure Git:

```sh
git config --global credential.https://r2ware.dev.helper r2ware
```

Clone a repository to trigger one-time browser device approval:

```sh
git clone https://r2ware.dev/git/<site-slug>.git
```

Sign out locally (remove cached session from Keychain):

```sh
git-credential-r2ware sign-out
```

## Build

```sh
mise run test
mise run build
```

