# Validation and review history

## Validation and remaining boundaries

Tests cover native session gates, forged/stale login proofs, user/owner/signer
isolation, passwordless management through real Unix IPC, restart auto-unlock,
legacy migration preserving entries, wrong-password non-destruction, interrupted
password updates, failed prior proposals, publication consistency during active
sessions, entropy failure with no persisted fallback, and failed writes closing
the correct user's cache. v1 and v2 complete-file fixtures match independent
libargon2/libsodium implementations; malformed headers/wrappers/body tags,
truncation, trailing bytes and cross-user substitution are rejected. The UI has
no normal password fields or standalone password-change/lock buttons; only
explicit migration/recovery exposes an old-password field.

Native builds and host tests do not prove real kernel authority, filesystem
crash durability, hardware behavior or every screen-lock timing. Independent
OS runtime fault injection and adversarial review remain necessary. No
hardware-backed anti-rollback, TPM, swap/core-dump exclusion, cloud sync,
recovery key or account-deletion cleanup is implemented. Managed buffers are
erased; compiler/register copies, raw OS input/IPC buffers and explicitly
revealed rendering/display copies are not all guaranteed scrubbed. Revocation
cannot recall secrets already delivered to an authorized app. C/Kome bindings
remain outside this first Rust API.

## Historical adversarial review, 2026-10-24 (v1 / wire 3)

This was an internal review of our implementation, not an independent security
certification. Concrete weaknesses were reproduced and corrected:

| Finding | Exposure / correction | Regression evidence |
| --- | --- | --- |
| Secret encoder reallocation released unwiped old memory | Memory-residency weakness; allocate separately and zeroize the old allocation before release | Allocator inspects the still-live allocation before free/realloc; test failed before the fix |
| Secure input retained editing/rendering copies | ViewKit's secure display alone did not guarantee buffer erasure; protect stored and temporary values, erase superseded editing buffers, move input ownership | Allocator verifies editing, extraction and destruction; accessibility/clipboard masking remains intact |
| A late reveal reappeared after focus loss | Background RPC completion could restore a secret even after blur/refocus; reject the old exposure generation and clear secret inputs on blur | Delayed-channel completion test failed before the fix |
| Storage trusted pathname metadata and insufficient ownership/link checks | Refuse foreign/non-private directories, use NOFOLLOW/NONBLOCK, validate the opened file's owner/type/mode/link count, and validate the preview lock file | Symlink lock and hard-linked vault were accepted before the fix; regression rejects both |
| Native credential inspection lacked source TRANSFER authority | Correct requests would be denied by the real kernel; open WAIT\|TRANSFER locally, export WAIT only, and close on success/error | A backend contract test enforces the kernel export rule and failed before the fix; native build also passes |
| Metadata replies exceeded the real kernel IPC limit | Native availability failure, hidden by Linux transport; enforce 8 KiB, paginate worst-case item/catalogue replies | Full-size records and catalogue cross AppCore transport under the native size limit |
| Reauthentication was not bound to the cached vault | With storage-write authority, replacing disk data with an older vault could let its password authorize newer cached secrets | Replacement-file test failed before the fix; publication fingerprint now rejects/locks |
| Locking did not invalidate delayed privileged work | A pre-lock unlock/grant request could arrive after locking; disable native access until authenticated activation, bind all password-authorized work to the captured epoch | Tests cover disabled startup, forged activation, stale unlock, cross-user activation and stale reveal/delete/grant/rekey |

Cryptographic format verification uses public, deterministic vectors generated
independently with `libargon2` (`argon2id_hash_raw`) and `libsodium`
(`crypto_aead_xchacha20poly1305_ietf_encrypt`). Derived key and complete serialized
vault bytes match; truncations, trailing bytes and modification of every byte in
the fixture are rejected. Decoder tests exercise 4096 malformed framed inputs;
this is regression coverage, not a sustained fuzzing campaign.

The service's normal runtime dependency graph (including all target adapters)
was compared with the official [RustSec database](https://github.com/RustSec/advisory-db)
snapshot `1645308cb4766561b0b274d8c93f7033a766fc96`. Relevant advisories were
RUSTSEC-2019-0019 (blake2), 2019-0029 (chacha20), 2020-0146 (generic-array),
2019-0035/2021-0023 (rand_core), and 2021-0100 (sha2). The resolved versions
0.10.6, 0.9.1, 0.14.7, 0.6.4 and 0.10.9 are outside their affected ranges.
No applicable advisory was found in that scoped comparison. This does not cover
all OS/UI dependencies, unpublished issues or our local libc/kernel forks.
The [zeroize documentation](https://docs.rs/zeroize/latest/zeroize/)
explicitly describes the reallocation caveat addressed above.

Residual boundaries requiring care:

- Native tests/builds do not establish end-to-end kernel capability, signed-image,
  POSIX credential, real filesystem crash-durability or screen-lock correctness.
  Those need OS runtime fault injection and independent adversarial review.
- Linux preview shares the host UID and does not provide production isolation
  against that UID's ptrace, preload, endpoint replacement or binary modification.
  Do not use preview isolation as evidence that production secrets are protected.
- Hardware-backed rollback prevention, swap/core-dump exclusion, TPM-backed keys
  and recovery are not implemented. Full disk rollback across restarts is not
  detected. A compromised privileged service/kernel or stolen decrypted memory
  is outside the enforced boundary.
- Managed buffers are erased, but compiler/register copies, raw OS input/IPC
  buffers, explicitly revealed text and rendering/display copies are not all
  guaranteed to be scrubbed. `TextFieldInteractionState::value()` and external
  bindings hand plaintext copies to their caller; sensitive consumers should
  transfer ownership with `take_value()` and erase their own buffers.
- Native startup accepts only the authenticated launching service-manager;
  restarting that manager requires coordinated service restart. Restart begins
  locked and does not silently restore a previous session's authority.

Final regression results for this review: protocol 4, service 14, AppCore 28,
service-manager 22, Keychain UI 5 and ViewKit 142 tests passed (215 total;
one pre-existing ViewKit test ignored). `mmake ui-check` passed. Native release
builds of keychain-service, service-manager and Keychain succeeded using the
existing SDK. The ordinary `mmake keychain-service` dependency path is still
blocked by the pre-existing SDK `sys/wait.h` include_next failure; a successful
direct build is not evidence of OS runtime correctness.
