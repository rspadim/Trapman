# SMB — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Differential: real Samba 4.23.15 (installed via `apk` in
  `alpine@sha256:deacde40…`), reached direct and behind an nginx
  stream front; all traffic container-internal.
- Honeypot client check: current `smbclient` 4.23.15 against the
  honeypot SMB listener, before and after the negotiation fix.

## Results

- Soak: SMB 85/85 expected.
- Observed signature `fe534d42` (SMB2 header magic).
- Negotiated dialect `0x0311` (SMB 3.1.1), with 3.1.1 negotiate
  contexts returned.
- Fronting test (real Samba): anonymous share listing identical
  direct vs behind the nginx stream front.
- Wrong password: `NT_STATUS_LOGON_FAILURE` identical direct vs
  fronted.
- Correct password: directory listing, get, and put identical
  direct vs fronted, including re-get of the put content.

## Known divergences

- Pre-fix (this round, earlier sequence): negotiation against the
  honeypot with current `smbclient` 4.23.15 FAILED with
  `NT_STATUS_INVALID_NETWORK_RESPONSE`.
- Root cause found and FIXED this round: negotiate-context offset
  must be read at spec offsets 28/32; encryption response must
  carry a single cipher; netname context type is `0x0005`.
- Post-fix live verification (this round): `Anonymous login
  successful`, IPC$ directory listing works.
- Post-fix: SMB3_02 dialect also works against the honeypot.
- Share enumeration via `smbclient -L` fails with an RPC fault
  (`DCERPC_NCA_S_UNSUPPORTED_TYPE`): the `srvsvc` pipe is listed on
  `IPC$` but share-enumeration RPCs are not implemented (documented in
  the `src/net/smb.js` header). Direct tree-connects to the seeded
  shares work. Found by the stock-client audit (2027-01-02); a known
  limitation, not yet implemented.
- Authenticated login via a stock client remains open, but the
  mechanism is now pinned down (live re-test 2027-01-02, Samba 4.17
  `smbclient` against an in-process-derived decoy credential): the
  server verifies the password correctly (wrong password →
  `NT_STATUS_LOGON_FAILURE`; correct password passes session setup
  server-side and, unit-tested, stock-shaped NTLMv2 identities
  verify), but the client then rejects our unsigned responses
  (`Bad SMB2 (sign_algo_id=1) signature` → its own
  `NT_STATUS_ACCESS_DENIED`). This is the unsigned-by-design
  limitation above, not a credential bug: a real Samba server signs,
  so default-configured stock clients cannot complete an
  authenticated session here until signing is implemented. The
  earlier example-run refusal (pre-NTLMv2-identity-fix) is recorded
  in `deploy/examples/protocols/smb/README.md`;
  `ALWAYS_SIGN` is no longer echoed in the Type2 flags (the persona
  never signs), which does not by itself change the stock client's
  3.1.1 signing requirement.

## Verdict

- Soak: pass (85/85 expected).
- Fronting a real Samba server does not break it: anonymous,
  wrong-password, and correct-password flows matched direct access.
- Initial honeypot negotiation failure is documented above and
  FIXED; post-fix live checks pass for negotiation and anonymous
  sessions (incl. SMB3_02). Decoy-credential login via a stock
  client is blocked client-side by our unsigned responses (live
  re-test 2027-01-02: server accepts the credential, client rejects
  the signature check — see Known divergences), and responses remain
  unsigned by design (`src/net/smb.js` SecurityMode).
