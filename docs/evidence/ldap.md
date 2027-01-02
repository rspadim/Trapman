# LDAP — evidence

## What was run

- Group B soak — image: `honeypot-machine:local`,
  `sha256:1b693e3d…e2096b164c8`.
- Container: `hp-soakB-6400`.
- Window: 2027-01-01T19:33:16Z to
  2027-01-01T19:49:48Z (992 s).
- Load: 978 probes at ~1/s across the
  group; 0 unexpected responses,
  0 timeouts, 0 premature closes.
- Memory: RSS 27.07 MiB to 33.3 MiB,
  then a plateau. Cleanup verified.
- LDAP probes in the soak: 140.
- Differential: honeypot compared with
  real OpenLDAP 2.6.15 using the same
  bind/search operations.

## Results

- Soak: 140/140 probes as expected.
- Anonymous bind returned code 0.
- RootDSE search returned entries.
- Wrong-password search on the honeypot
  returned entries; on real OpenLDAP
  it returned Invalid credentials (49).
- Wrong-scope search: both servers
  returned result code 32.
- SASL error behaviour was identical
  on honeypot and real OpenLDAP.

## Known divergences

- Any-bind succeeds by design: wrong
  passwords are accepted and searches
  proceed, where real OpenLDAP returns
  Invalid credentials (49).
- Update 2027-01-02 (stock-client audit): the WhoAmI extended
  operation is now answered (success + authzId: `dn:<bound DN>` after
  a successful bind, empty for anonymous), so stock `ldapwhoami`
  works. The rootDSE `supportedExtension` advertises WhoAmI only,
  under the wire OID `1.3.6.1.4.1.4203.1.11.3` captured from the stock
  client (the handler also accepts the `…11.16` alias);
  a real OpenLDAP also advertises StartTLS and Password Modify,
  which this persona does not offer (52, as before).
- Wrong scope: both return 32; the
  honeypot adds a diagnostic text field
  the real server does not send.
  Cosmetic only.
- SASL failures match the real server.

## Verdict

Bind/search plumbing and error codes
track OpenLDAP 2.6.15 closely, with the
deliberate exception that no bind is
ever refused. An attacker probing
credential validity learns nothing,
which is the intended honeypot trade.

Index: [evidence index](README.md).
