# Observability

[← authent README](../README.md)

## Flow observations

`Config.Observer` receives an `authent.Event` for every observed flow:

```go
a, err := authent.New(authent.Config{
	Store:    st,
	Observer: authent.SlogObserver(logger),
})
```

| Field | Meaning |
|---|---|
| `Tenant` | The tenant ID |
| `Op` | The flow, such as `sign_in`, `change_password`, or `oauth_revoke`. See `authent.Op` and its constants. |
| `Outcome` | `success`, `pending` (a second factor is needed), `rejected` (an `*authent.Error`), or `error` (a failure such as a store or mail error) |
| `Code` | The reason for a rejected flow, when available |
| `Subject` | The user, on success or when pending |
| `Duration` | How long the flow took |
| `IP`, `UserAgent` | The request's client IP and User-Agent, when supplied |

`authhttp` sets the request details from the remote address and the
User-Agent header. Behind a trusted proxy, configure `Options.ClientIP`
to resolve the client IP. Other transports can call
`authent.WithClientInfo` before running a flow. Use operation, outcome,
and code for metrics. Client details and subject IDs can have high
cardinality.

Events carry no passwords, tokens, hashes or email address fields.
The code can be more specific than the error a client sees. For example,
sign-in for an unknown address reports `unknown_user` to the observer
and returns `invalid_credentials` to the client.

`Observe` runs synchronously and must be quick and safe for concurrent
use. Authent recovers panics in it. When the caller supplies a transaction,
the flow observation is delivered before the caller commits. For a
consumer that needs committed account changes, use the SQL outbox.

## Durable account events

`sqlstore` keeps account events in the prefixed `account_events` table.
Apply its DDL from `Store.Schema()` before deploying. Each record has
a stable ID, tenant, occurrence time, event type, optional subject and
sign-in failure code, and the same bounded request details as `Event`.
A failed sign-in omits the subject.

| Event | What it records |
|---|---|
| `sign_in_succeeded`, `sign_in_failed` | A session issued after authentication or a failed sign-in. For MFA, success is recorded when the second factor completes and a session is issued. |
| `signed_up` | An account was created, including provisioning and password migration. Password sign-up creates the account before verifying the email. |
| `password_changed` | A password was set, changed, reset, removed or imported. |
| `email_changed`, `email_verified` | An address changed or an existing address became verified. |
| `factors_changed` | A passkey, TOTP enrollment, recovery code set or linked provider account was changed. |
| `session_revoked` | A logout or revocation removed sessions or remembered devices. |
| `user_disabled`, `user_enabled`, `user_deleted` | A user's status changed or the account was deleted. |
| `oauth_consented`, `oauth_revoked` | OAuth consent was approved or a saved consent or grant was removed. Disconnecting a client can revoke several records. |

For durable account changes, the outbox insert commits or rolls back
with the SQL mutation. The same holds for session creation and
revocation when sessions use the same SQL store. With a separate
`Config.Ephemeral` store, authent writes the SQL event after the session
operation succeeds. A process or database failure between those
operations can leave an event missing. Failed sign-ins are recorded
independently of account mutations. The original sign-in error is
returned if its outbox write fails, and the observer receives a
`record_account_event` error.

A worker can read and acknowledge records for a tenant:

```go
events, err := st.AccountEvents(ctx, tenantID, 100)
if err != nil {
    return err
}
for _, event := range events {
    if err := deliver(ctx, event); err != nil {
        return err // the event remains pending for retry
    }
    if err := st.AcknowledgeAccountEvent(ctx, tenantID, event.ID); err != nil {
        return err
    }
}
```

Use the event ID as the idempotency key. Multiple consumers can read the
same event, and a crash between delivery and acknowledgement can cause
redelivery. To keep an audit history, persist a copy in the destination
before acknowledging. Set access and retention policies for the outbox
and its consumers because IP and User-Agent can identify a device.

## Durable admin audit events

SQL stores append versioned admin audit records to the prefixed
`admin_audit_events` table. Apply its DDL from `Store.Schema()` before
deploying, including when upgrading an existing database. `Store.Check`
checks for the table. The history is independent of the account outbox and
has no delivery acknowledgement. Manage retention in the database.

The application authenticates the principal and authorizes the requested
operation on the target tenant, organization, and resource. After
authentication, attach an opaque actor ID and a request ID to the context
using `authent.WithAdminActor`. Use actor kinds `human`, `service`, `scim`
(for an authenticated SCIM connection), or `system` (for a named background
job or component). Calls without an actor are recorded as `unattributed`.
Use stable, nonsecret IDs. In particular, avoid supplying credentials,
session tokens, raw headers, or email addresses as identifiers.

```go
ctx, err := authent.WithAdminActor(ctx, authent.AdminActor{
    Kind: authent.AdminActorHuman,
    ID:   administratorID,
}, requestID)
if err != nil {
    return err
}
return tenant.Users().RemoveFactors(ctx, userID)
```

Each record contains a version (currently 1), a stable event ID, an
occurrence timestamp in UTC, an action, an actor, a target, an outcome, and
the optional request ID. The timestamp is taken at the audit write. The
target contains the tenant ID, an optional organization ID, and the
resource ID. The two covered mutations are tenant-scoped and leave the
organization ID empty. Read records for one tenant with
`st.AdminAuditEvents(ctx, tenantID, afterID, limit)`. Start with an empty
`afterID` and pass the last event ID to page through the history. For a
consistent scan use a database snapshot. An earlier ID can commit after
a later ID, so a page cursor is unsuitable as a delivery checkpoint.
Use a context outside the caller's transaction to read committed results.
Authorize access to the audit history in the application.

| Action | Target resource | Allowlisted change details |
|---|---|---|
| `tenant.settings.update` | Tenant ID | `changed_policy_fields` names the allowlisted policy overrides that changed in storage. It is omitted when none did. |
| `user.factors.remove` | User ID | `factors_removed` reports whether any TOTP, recovery-code, or passkey rows were deleted. |

The tenant policy field names are `access_token_ttl`, `email_change_ttl`,
`email_verification_ttl`, `id_token_ttl`, `invitation_ttl`, `mfa_ttl`,
`organizations_enabled`, `passkey_attestation`, `passkey_enabled`,
`passkey_ttl`, `password_enabled`, `password_max_length`,
`password_min_length`, `password_reset_ttl`, `password_sign_up`,
`reauthentication_window`, `refresh_enabled`, `refresh_grant_ttl`,
`require_breach_check`, `require_mfa`, `require_verified_email`,
`social_sign_up`, `social_ttl`, `step_up_attempts`, and `totp_enabled`.
Policy values, password blocklists, provider configuration, credentials,
tokens, and hashes are excluded from change details.

For `Tenant.UpdateSettings` and `Users.RemoveFactors`, the `succeeded`
record and the covered SQL writes commit or roll back together, including
inside an application-owned transaction. An audit insert failure returns
an error and rolls back the covered writes, using a savepoint when the
caller owns the transaction. Successful calls that leave the covered
data unchanged also record the outcome. The MFA record describes factor
deletion. Session revocation and back-channel logout still follow their
existing contracts, including when sessions are stored separately.
`Observer` and the account outbox keep their existing behavior.

To record a denial before calling the management API, or a rejection or
failure after the mutation transaction has ended, call
`Store.RecordAdminAuditAttempt` with the same attribution context, the
action, the target, and `AdminAuditDenied`, `AdminAuditRejected`, or
`AdminAuditFailed`. The attempt uses the store's base connection and
commits independently of the mutation transaction. Use a live context
and handle the returned audit write error in the application. The store
does not automatically record failed attempts. A caller can record a
failed follow-up to a committed mutation with the same request ID.

```go
err := st.RecordAdminAuditAttempt(ctx, authent.AdminRemoveUserFactors,
    authent.AdminAuditTarget{
        Tenant: tenant.ID(), Organization: organizationID, ResourceID: userID,
    }, authent.AdminAuditDenied)
```
