# keychain.service

An encrypted local vault per OS user. Native operation follows successful OS
login; Keychain.app has no separate password for ordinary operations. The
service owns the encryption keys and storage. AppCore is the application API;
Keychain.app is the built-in management UI. Policy remains in userspace.

## Linux preview

`mmake preview-keychain` and `mmake ui` run the same encrypted format with an
explicitly disposable development session. A random preview credential exists
only in memory. It is not a stored host password, is not passed in argv/env and
is not a claim of real OS authentication. The launcher pins client executable
inodes/package IDs; SO_PEERCRED checks the host UID. `--auto-session` refuses an
existing vault instead of converting persistent data to an unrecoverable random
credential. Old `out/preview/config/keychain` data is left untouched. Both preview
entrypoints stop the daemon and discard temporary session data on exit.

Host-UID ptrace/preload/binary modification is outside preview isolation. Native
login flow uses the pinned account/session services instead. Restarting either
pinned authority requires a coordinated keychain restart; restart starts closed.

- [Login, vault storage and password changes](docs/vault.md)
- [Validation and review history](docs/verification.md)
