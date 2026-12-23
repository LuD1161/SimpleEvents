# Captured Okta System Log records (scrubbed)

`records.json` holds 73 Okta System Log records captured from a dedicated Okta developer org that was created
for this purpose and holds no real users or data. They came from two runs: one that drove admin actions through
the Management API (users, groups, apps, OAuth clients, admin roles, factor resets) and one of interactive
sign-ins in a browser and with Okta Verify (password, passkey and push factors, an approved push, a denied push,
an unanswered push, wrong passwords, sign-out, OAuth token grants).

There is one record per event type and outcome (`outcome.result`); `user.authentication.auth_via_mfa` keeps one per
factor as well, so a denied push and a wrong password are both present.

**Every value that could identify the org, a person, a device or a network is synthetic.** Ids, uuids, session
and transaction ids, request ids, hashes, tokens and fingerprints were replaced consistently (the same original
value always maps to the same synthetic one, so references between fields still line up). Names and emails are
`Example User N` and `userN@example.com`, the org is `example.okta.com`, addresses are in the documentation ranges
(192.0.2.0/24, 198.51.100.0/24), places, AS numbers and network owners are invented, and user agents are generic.
The structure, key names, value types and the enumerated fields (`eventType`, `outcome`, `severity`,
`displayMessage`, `legacyEventType`, `authenticationContext`, target types, `debugData` keys) are as Okta sent them.

`realism_test.go` compares what the source generates with these records; `realism_known_test.go` lists the
differences known today.
