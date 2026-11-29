# Passkeys

Set `Config.Passkey` with an RP ID, RP name, and exact origins. The RP ID must be a registrable domain and each origin must be an allowed HTTPS origin (localhost HTTP is permitted for development). The embedded WebAuthn relying party verifies the challenge, origin, RP ID, user presence and verification, signature, and signature counter.

Registration has two calls. `BeginPasskeyRegistration` needs an existing session and returns creation options and a pending ID. Pass the options to `PublicKeyCredential.parseCreationOptionsFromJSON`, create the credential, and send `credential.toJSON()` to `FinishPasskeyRegistration` with the pending ID. The server stores the public key and user handle. The pending ID is single-use. Registration revokes existing sessions so the next sign-in must use an enrolled factor.

For a discoverable sign-in, call `PasskeyOptions` without an email. For a password second factor, pass the pending ID returned by password sign-in. The result contains request options and a distinct passkey pending ID. Pass the options to `PublicKeyCredential.parseRequestOptionsFromJSON` and send the browser response to `SignIn(PasskeyAssertion)` for a standalone sign-in or `Continue(passwordPending, PasskeyAssertion)` for a second factor. For step-up, call `PasskeyOptions` with the current session token, then `StepUp` with the same token and assertion. `authhttp` exposes these flows through the passkey routes in [HTTP](http.md).

Store implementations keep credentials tenant scoped. The SQL schema adds `passkeys`; add the generated DDL to your migration. Use a rate limiter on passkey endpoints, as on other authentication endpoints.
