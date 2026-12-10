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
CI exercises the installed helper on Linux and Windows AMD64 and on both Mac
architectures; the other release targets are cross-build verified.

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

## Build

```sh
mise run test
mise run build
```

