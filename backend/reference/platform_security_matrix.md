# eleVADR platform security matrix

Stage 7 turns the platform role labels into enforced authorization boundaries. The backend is authoritative; frontend controls mirror the same policy for usability.

| Capability | Admin | Analyst | Read Only |
| --- | :---: | :---: | :---: |
| View/open own saved reports | Yes | Yes | Yes |
| View retained PCAP metadata | Yes | Yes | Yes |
| Upload/analyze PCAP | Yes | Yes | No |
| Re-analyze retained PCAP | Yes | Yes | No |
| Change Analysis Context/modules | Yes | Yes | No |
| Rename/delete own reports | Yes | Yes | No |
| Delete retained PCAP | Yes | Yes | No |
| Cancel analysis/discovery jobs | Yes | Yes | No |
| Change own password | Yes | Yes | Yes |
| Manage users/roles | Yes | No | No |

## Security rules

- Authentication remains disabled by default until explicitly enabled.
- JWTs use the fixed HS256 algorithm and reject tampered, expired, or incorrectly signed tokens.
- Passwords use Argon2 verification and are never stored in plaintext.
- Disabled accounts and current roles are resolved against MongoDB, so disabling an account or changing a role takes effect without waiting for an older JWT to expire.
- Saved reports and retained PCAPs remain owner-scoped. Cross-user object access returns not-found behavior rather than disclosing another user's object.
- Read-only enforcement occurs at the HTTP boundary before analysis, mutation, deletion, re-analysis, or cancellation work begins.
- User administration remains separately admin-only, and at least one active administrator always remains: demoting or disabling the last one is refused.
- Analysis and context-discovery jobs run through a bounded pool (default 2 at a time, 8 waiting, 3 per account); a request beyond that is refused with 429 before its upload is stored, so a few large uploads cannot exhaust CPU or memory.
- `/health` answers only `{"status": "ok"}` to unauthenticated callers when authentication is enabled; detector, contract and Zeek runtime details require a valid token.
- Failed-login audit records keep the attempted username only when it names a real account; anything else is stored as a short hash and a length, because people sometimes type their password into the username box.
- At startup and in the deployment preflight, eleVADR warns when the secrets file, storage or backups sit inside a cloud-synced folder (OneDrive, Dropbox, Google Drive and similar).
- Retained Zeek evidence belongs to the user who extracted it. Another user presenting the token is treated exactly like an expired token, so tokens neither grant access across accounts nor reveal that they exist.
- The frontend hides or disables write controls for read-only accounts, but frontend state is never treated as authorization.
- Every request is checked before routing: the `Host` header must be a loopback name, the bound address, or listed in `ELEVADR_ALLOWED_HOSTS` (DNS-rebinding defense), and state-changing requests that carry an `Origin` must come from the CORS allow list (forged-request defense). Both refuse with 403 and apply even when authentication is disabled.
- Zeek, which parses untrusted capture files, runs in Docker with no network, all capabilities dropped except `DAC_OVERRIDE`, no privilege escalation, and process, memory (no swap) and CPU limits. Every Zeek run, native or Docker, has a wall-clock limit (default one hour). `ELEVADR_ZEEK_IMAGE_DIGEST` optionally refuses an image whose digest differs from the pinned one. The native runtime has no sandbox of its own.
