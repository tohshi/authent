# Observability

[← authent README](../README.md)

`Config.Observer` receives an `authent.Event` for every flow a tenant runs:

```go
a, err := authent.New(authent.Config{
	Store:    st,
	Observer: authent.SlogObserver(logger),
})
```

| Field | |
|---|---|
| `Tenant` | The tenant ID |
| `Op` | `sign_up`, `sign_in`, `session`, `sign_out`, `step_up`, `import_password_hash`, `complete_social`, `check_permission`, `create_password_user`, `delete_user`, `set_user_disabled`, `list_user_sessions`, `revoke_user_session`, `revoke_user_sessions`, `authorize`, `oauth_consent`, `oauth_token`, `oauth_introspect`, `oauth_revoke`, `userinfo`, `end_session`, `continue`, `request_password_reset`, `reset_password`, `request_email_verification`, `verify_email`, `begin_totp`, `confirm_totp`, `begin_passkey_registration`, `register_passkey`, `change_password`, `add_password`, `request_email_change`, `confirm_email_change`, `list_factors`, `remove_passkey`, `rename_passkey`, `remove_totp`, `regenerate_recovery_codes`, `delete_account`, `list_sessions`, `revoke_session`, `revoke_other_sessions`, `list_grants`, `revoke_grant`, `get_user`, `list_users`, `list_user_factors`, `remove_user_factors`, `require_password_reset`, `notify` |
| `Outcome` | `success`, `pending` (the first factor passed and a second factor is needed; `continue` reports it), `rejected` (an `*authent.Error`), or `error` (no decision, such as a store failure, or mail that could not be sent) |
| `Code` | Why a flow was rejected |
| `Subject` | The user, on success and when pending |
| `Duration` | How long the flow took |

Events never carry passwords, tokens, their hashes or email addresses.
Their `Code` can be more specific than the error a client sees: a sign-in
for an unknown email has `unknown_user`, and one for a disabled user
`account_disabled`, where the client gets `invalid_credentials`.

`Observe` runs synchronously and must be quick and safe for concurrent use.
A panic in it is recovered and discarded.
