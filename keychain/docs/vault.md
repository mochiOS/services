# Login, vault storage and password changes

## Login and authority

- Secure UI verifies the built-in user-service endpoint before submitting a
  password. Login/setup temporary password strings and encoded credential
  frames use explicit zeroization, including error paths.
- Native `user.service` verifies the account password and then forwards the
  password, OS UID, current session epoch and account-credential generation tag
  over authenticated IPC. The tag is SHA-256 of the encoded account verifier;
  it selects a credential generation and is never used as an encryption key.
- Credential handoff requires `keychain.authentication`, the built-in
  `org.mochios.user` identity and the exact user-service process pinned at
  keychain startup. Ordinary apps cannot forge an authentication handoff.
- Valid login material is held in a pending state. It does not authorize app
  access until the exact launching service-manager activates that OS UID.
  Pending proofs are admitted for at most 60 seconds; they are discarded on
  lock, activation, replacement and expired-request cleanup. Cleanup on expiry
  is request-driven, not a guarantee of a timer-driven memory wipe.
- Screen lock/logout clears keys, pending proofs and recovery wrapping keys.
  Session epochs begin with CSPRNG output and advance on lock/activation. Old
  approvals and login handoffs cannot reopen a later session. Native startup
  without an authenticated bootstrap controller is rejected.
- Caller package/signer/provenance come from kernel security context. An actual
  sender ProcessHandle is opened with WAIT|TRANSFER; only WAIT is exported to
  POSIX for real/effective UID inspection. The local source is always closed.
  Set-ID callers are rejected. Request fields never choose an app caller's UID.
- Normal reads/writes require `keychain.access` and match the owner or a read
  grant. Management requires the built-in Keychain identity and
  `keychain.manage`; reveal/delete/grant/revoke use the authenticated session,
  its captured epoch and explicit UI actions, without another password prompt.
  Grants do not allow mutation/deletion and cannot cross OS users. Signing-key
  replacement is a different app identity requiring a new grant.
- Native AppCore/user-service clients verify the built-in keychain endpoint
  before sending anything secret and require `process.inspect` for that check.

No password or usable plaintext vault key is written beside the ciphertext.
A hash of the OS password verifier is not a substitute for a decryption key.

## Encrypted format and storage

Files are `/var/lib/keychain/<uid>.vault`; the directory is service-owned 0700,
files are 0600. NOFOLLOW/NONBLOCK and opened-file owner/type/mode/link-count
validation reject unexpected objects. Only ciphertext is written through a
private synced temporary file, atomic rename and directory sync. Storage or
integrity errors clear the affected user's cached keys; cached publication
fingerprints prevent a different on-disk file authorizing in-memory secrets.

`MKEYV002` uses a CSPRNG-generated 32-byte data key. A login password derives a
separate wrapping key with Argon2id v1.3 (64 MiB, three passes, one lane), a
random 16-byte salt, and a 32-byte output. XChaCha20-Poly1305 wraps the data key
with a fresh 24-byte nonce and domain-separated AAD binding UID, credential tag
and salt. The complete header and wrapped-key slots authenticate the encrypted
body, which has its own fresh 24-byte nonce on each publication. Every item,
owner, account, label, service, grant and secret remains encrypted.

The canonical 64-byte v2 header contains magic, UID, version, slot count, body
nonce and ciphertext length; reserved bytes must be zero. Each 120-byte slot is
credential tag (32), salt (16), wrapping nonce (24), wrapped data key/tag (48).
Only one or two distinct slots are accepted. Lengths and parsing are bounded.
The data key remains random when the login password changes. Explicit key,
secret, KDF working-memory and wire buffers use zeroizing ownership.

Limits remain 256 items, 16 read grants/item, 4096 secret bytes/item and 2 MiB
per file. IPC is bounded to the native 8 KiB limit: item pages contain at most
two worst-case records, catalogue pages 32 identities. Revision/count checks
prevent mixed pages. Wire magic is `MKCHN004`; rebuild clients and daemons
together. `MKEYV001` encrypted files are preserved and can be migrated.

## Password changes, migration and failures

Before the account DB changes a password, user.service asks keychain to install
two encrypted wrappers: the wrapper matching the authoritative *current* DB tag
and the proposed new wrapper. The current data key protects the latest data
under either credential. A failed earlier proposal is never mistaken for the
current DB credential. If wrapping cannot be made durable, the account DB is
not updated. The account DB syncs the new file and directory before reporting
success; uncertain save errors stop further authentication/writes until restart.

The next successful login activation consolidates the wrappers to the credential
generation verified by user.service. This supports a crash before or after the
account DB update. Until that activation, both previous and proposed passwords
may decrypt a prepared on-disk vault; historical copies cannot be recalled.
An unlocked v2 vault is required to change a password for an existing protected
account; an unavailable/legacy vault makes that change fail rather than silently
lose the data key. Initial account setup (no vault yet) is supported, and a
successful password-setting operation stages login material for first activation.

For v1 data whose old Keychain password differs from the login password,
Keychain.app asks for the old password once for migration. Successful recovery
rotates the data key and rewraps it using the login-derived key already supplied
by authenticated user.service. Wrong passwords, tampering and storage failures
never replace a vault with an empty one. If the old password already matches
the login password, migration is automatic. A login-password reset outside this
coordinated path may similarly require one-time old-password recovery.

Automatic OS sign-in without password-derived login material does not invent a
key or weaken storage protection. The vault stays unavailable; locking the screen
and authenticating with the OS password supplies the missing material. A
keychain handoff error does not report a false account-password failure: OS
authentication may succeed while the vault remains closed. Account-password
strength (including passwordless accounts) bounds offline protection.
