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
| `AdaptiveMFA` | After an accepted password, the tenant's adaptive MFA mode, browser recognition reason, and whether the policy would require MFA |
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

`SlogObserver` emits `adaptive_mfa_mode`, `adaptive_mfa_reason`, and
`adaptive_mfa_require_mfa` when it assessed a password sign-in. The
requirement describes the policy's proposed action in report-only mode.
If the browser recognition store cannot be read, the reason is
`recognition_unavailable` and enforcement requires a second factor.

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
`admin_audit_events` table. Apply the admin audit DDL from `Store.Schema()`,
including the new `admin_audit_state` table, and run `Store.Check` before
deploying. This upgrade keeps the existing events and their IDs. Drain
older writers and their transactions before starting new writers or
checkpointed exports. Older writers bypass the ordering and retention
state, so mixing writer versions can create gaps.

If `admin_audit_events` already exists, add `actor_tenant` before deploying.
Use the configured table prefix in the migration. This column defaults to an
empty string for existing events. On PostgreSQL and SQLite, use the following
statement.

```sql
ALTER TABLE authent_admin_audit_events ADD COLUMN actor_tenant TEXT NOT NULL DEFAULT '';
```

On MySQL, use this statement.

```sql
ALTER TABLE authent_admin_audit_events ADD COLUMN actor_tenant VARBINARY(64) NOT NULL DEFAULT '';
```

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
resource ID. Organization-scoped changes include the organization ID.
For a human authenticated in a separate tenant, set `AdminActor.Tenant`
to that tenant's ID. An omitted `actor.tenant` means a human actor belongs
to the target tenant. See [operators in a separate tenant](tenants.md#operators-in-a-separate-tenant).

### Query admin audit history

Call `Store.QueryAdminAuditEvents(ctx, tenantID, query)` outside an
application-owned SQL transaction. Authenticate the caller and authorize
audit-history access for the tenant before querying. An organization
administrator should receive only records for organizations they may
inspect. Derive the tenant and organization scope from the caller's
authorization and apply that scope to every page. Grant tenant-wide
history, retention, and export access separately. Authorize an export's
destination and any users who can read the exported data.

`sqlstore.AdminAuditQuery` combines an occurrence-time interval with exact
organization, actor kind, actor ID, actor tenant, action, target resource ID,
and request ID filters. Set `RequestID` to find events for a request ID supplied
through `authent.WithAdminActor`. An empty `RequestID` includes all events.
`ActorTenant` matches human actors. For events without an explicit
actor tenant, it matches the event's target tenant. An empty `ActorTenant`
filter includes all actors. `From` is inclusive and `Before` is exclusive.
A nil organization filter includes all organizations. A pointer to an
empty organization string selects events without an organization. The page
size defaults to 100 and may be set to 1–1000.

Start with a nil `AfterID` to read from the oldest retained event. For
the next page, point `AfterID` to `page.NextID` and repeat the same filters.
The query returns records in ID order. Each writer holds a tenant lock
until its audit transaction commits, so new commits extend the sequence.
New matching events can appear in later pages. `HasMore` reports whether
the same read saw more matching data. Occurrence timestamps can differ
from ID order, for example when database clients have different clocks.
`Store.AdminAuditEvents` remains available for inspecting raw ID ranges
and caller-owned transactions. Checkpointed consumers use
`QueryAdminAuditEvents` for retention and committed-read checks.

### Export and retain admin audit history

Use an unfiltered query to export the entire authorized tenant stream.
Store a checkpoint per tenant and destination, with one live worker per
checkpoint or a lease that fences concurrent progress updates. Treat the
stable event ID together with the tenant ID as the destination's
idempotency key. Apply each event durably before saving its ID. Stop at
the first delivery or checkpoint error. Retry with backoff from the last
saved checkpoint so a failed event can be retried and a committed effect
can be safely deduplicated.

This example drains available pages to a destination. Its checkpoint
store distinguishes a missing checkpoint (nil) from a saved empty ID.

```go
type auditDestination interface {
    LoadCheckpoint(ctx context.Context, tenant string) (*string, error)
    SaveCheckpoint(ctx context.Context, tenant, id string) error
    // ApplyOnce commits the effect and its (tenant, event ID) deduplication
    // key together in the destination.
    ApplyOnce(ctx context.Context, tenant string, event authent.AdminAuditEvent) error
}

func exportAudit(ctx context.Context, st *sqlstore.Store, dst auditDestination, tenant string) error {
    after, err := dst.LoadCheckpoint(ctx, tenant)
    if err != nil {
        return err
    }
    for {
        page, err := st.QueryAdminAuditEvents(ctx, tenant, sqlstore.AdminAuditQuery{AfterID: after})
        if err != nil {
            return err
        }
        if after == nil {
            // Save the starting boundary before processing the first event.
            if err := dst.SaveCheckpoint(ctx, tenant, page.PrunedThroughID); err != nil {
                return err
            }
        }
        for _, event := range page.Events {
            if err := dst.ApplyOnce(ctx, tenant, event); err != nil {
                return err
            }
            if err := dst.SaveCheckpoint(ctx, tenant, event.ID); err != nil {
                return err
            }
        }
        if !page.HasMore {
            return nil
        }
        after = &page.NextID
    }
}
```

For example, if delivery of event B fails after event A is checkpointed,
the next call resumes after A and retries B before later events. If B was
committed and saving its checkpoint failed, the destination's key makes
the retried delivery harmless. A destination that stores the exported
events themselves can use a unique key on `(tenant_id, event_id)` and an
insert that ignores an existing key.

Poll again after an empty or final page. Report the age of the first
pending event using `OccurredAt`, the last successful checkpoint time,
and repeated pages with `HasMore` to observe lag. Alert on
`sqlstore.ErrAdminAuditCursorExpired`: retention removed events after the
saved checkpoint, including if it was a saved empty ID. An ID exactly at
the pruned boundary still resumes normally. Recover missing records from
an archive if available. If a gap is accepted, record it and explicitly
start a new scan with a nil checkpoint. An unknown cursor that is neither
retained nor the pruning boundary returns
`sqlstore.ErrInvalidAdminAuditCursor`; check the tenant, destination, and
database before resetting progress.

Set a retention duration in the application and schedule
`Store.PruneAdminAuditEvents(ctx, tenantID, now.Add(-retention))` for each
tenant. The store keeps history until pruning is called. It deletes only
the contiguous prefix whose events occurred before the cutoff; an
out-of-order timestamp can retain some older records longer. Keep the
state table with the audit history when backing up or restoring the
database. Delivering an event or saving a checkpoint only changes the
destination's progress. Account outbox acknowledgements apply to their
own table.

Admin audit records omit client IP and User-Agent. Keep them out of actor,
resource, and request IDs. If application logs collect these fields for
incident response, connect the records using an opaque request ID and
apply access and retention policies to the logs and any copies.

### Recorded management operations

| Management area | Automatically recorded SQL changes |
|---|---|
| Tenants | Settings and policy overrides. Records list changed field names. |
| Organizations | Creation, rename, deletion, policy and SSO settings, SAML certificate rotation, domain claims and verification, and invitation issue, renewal, acceptance and revocation. |
| Membership | Direct changes, invitation acceptance, SSO auto-join, SCIM synchronization, and removal on user or organization deletion. Details include the previous and resulting role and the ReBAC revision. |
| SCIM | Connection creation, configuration updates, token rotation and deletion. User and group changes identify the connection and resource, and user deactivation has its own action. Bearer-token calls are attributed to the authenticated connection. |
| OAuth | Client creation, partial updates, replacement and deletion, registration-token issuance and use for tokens with an audit ID, and signing-key staging, activation, retirement and removal. Client updates, replacements and deletions indicate when an edit invalidates grants and consents. |
| API keys | Issuance and revocation, with the public key ID and owner ID. |
| Support | Provisioning, suspension and re-enablement, deletion, required password reset, factor removal, MFA enrollment proof issuance, and session revocation. These events carry the `support` origin. |

A `succeeded` event describes a committed step. Each covered SQL mutation
and its audit insert use the same transaction. An audit insert failure
rolls back that step, using a savepoint inside a caller-owned transaction.
An operation that writes several times can commit earlier steps even
when a later step fails. Use `details.operation_id` to correlate the
steps, for example a SCIM group update and the resulting role changes.
`details.origin` identifies the flow that initiated the change, such as
`admin`, `scim`, `invitation`, `sso`, `registration`, or `support`.
Independent requests can be correlated with an application-supplied
`request_id`.

Policy details contain allowlisted field names. SAML certificate changes
include the previous and resulting public certificate fingerprints.
Credentials, credential hashes, email addresses, and raw configuration
are excluded from the records. Use nonsecret identifiers for application
resources and avoid putting personal data in configured role names.

Local session revocation, logout queuing and relying-party notification
have distinct actions. For administrative calls within a caller-owned SQL
transaction, run `Tenant.DeliverPendingLogouts` after commit or from a
worker. A successful notification records an HTTP success from the relying
party. Delivery and audit errors for notifications are reported through
the Observer. With a separate ephemeral store, session revocation is
recorded after the store reports success. The two stores have independent
transaction boundaries.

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

Successful privileged reads can be recorded at the application boundary
after authorization and before returning sensitive data. A denied read
uses `RecordAdminAuditAttempt` with the same read action.

```go
target := authent.AdminAuditTarget{Tenant: tenant.ID(), ResourceID: userID}
if !canReadUser {
    if err := st.RecordAdminAuditAttempt(ctx, authent.AdminReadUser, target,
        authent.AdminAuditDenied); err != nil {
        return err
    }
    return authent.ErrForbidden
}

user, err := tenant.Users().Get(ctx, userID)
if err != nil {
    return err
}
if err := st.RecordAdminAuditRead(ctx, authent.AdminReadUser, target); err != nil {
    return err
}
return writeUser(user)
```
