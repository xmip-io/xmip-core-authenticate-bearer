# xmip-core-authenticate-bearer

Authenticate by an opaque bearer token (RFC 6750), both sides. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

Whoever bears the token is taken for whoever it was issued to: possession, and nothing else. A token an issuer signed is `jwt`'s, one an authorization server vouches for is `oauth2`'s.

- **Inward**, `BearerAuthenticator` verifies a `bearer` claim, the token's first eight characters, with the token riding as the `bearer.token` proof. It hashes the token, compares it with every token it holds in constant time, checks that the claim is that token's short form or the name it was issued under, then reads the expiry. The tokens are the capability's hashed secret store, `authenticate::secret`, which `api-key` shares. An unknown token is refused without saying what the store holds.
- **Outward**, `BearerPresenter` presents a `bearer` identity as `Bearer <token>` in HTTP's `Authorization` (ADR-0019 clause 3), the token held to RFC 6750's `b64token` first, so a line break cannot end the header. SASL's OAUTHBEARER is not presented: its framing is left to the technology that needs it (ADR-0019, amendment 2026-12-04).

`xmip-service` links the presenter, behind `authenticate-bearer`, which the Google transports bring; it does not link the authenticator (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
