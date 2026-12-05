# ADR-0008: Auth with KSeF token, rev2 status, opt-in IP binding

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05

## Context
Prod deprecates `GET /auth/{ref}` (sunset 2027-06-15) in favour of `GET /auth/rev2/{ref}`.
`POST /auth/ksef-token` accepts `publicKeyId` and an optional `authorizationPolicy.allowedIps`, which
binds the access token to IPv4 addresses. The challenge response returns `clientIp`. Token auth is
legally limited to 2026-12-31 under the regulation in force. A draft amendment extends old tokens to
2027-11-30, and MF says `POST /auth/ksef-token` keeps its contract (ksef-api#885).

## Decision
- Flow: challenge -> RSA-OAEP(`token|timestampMs`) with `publicKeyId` -> `POST /auth/ksef-token` ->
  poll `GET /auth/rev2/{ref}` -> redeem -> refresh when needed. Tokens in memory only.
- IP binding is opt-in per profile (`bind_ip = true`): send `allowedIps.ip4Addresses = [clientIp]` when
  `clientIp` is IPv4. Behaviour on an IP change gets verified on TEST before it is documented.
- Parse the non-secret token parts (`nip-…`, `exp-…`) best effort, to catch a NIP mismatch early and warn
  before expiry. Skip silently if the format differs.
- Auth sits behind a trait. KSeF certificate + XAdES auth is deferred to a later version.

## Consequences
If the amendment isn't published, token auth stops working on 2027-01-01 and v1 needs certificate auth.
This is tracked as the main project risk.

## Alternatives considered
IP binding on by default: stronger, but breaks sessions on VPN or network changes before we know how
KSeF reacts.
