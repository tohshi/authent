# ReBAC

[← authent README](../README.md)

Set `Config.ReBAC` to one relationship-based authorization schema for
the application. Every tenant uses that schema and has its own tuples,
revision numbers, and change history. The `user` type represents
identities, with the ID returned in `Session.Subject`.

```go
schema, err := rebac.ParseSchema(`
type user
type group {
	relation member: [user, group#member]
}
type doc {
	relation viewer: [user, group#member]
}`, nil)
if err != nil {
	return err
}
a, err := authent.New(authent.Config{
	Store: st, Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)}, ReBAC: schema,
})
```

Use the tenant that owns the document and a session loaded for the
current request.

```go
object := rebac.Obj("doc", "readme")
grant := rebac.Tuple{
	Object: object, Relation: "viewer",
	Subject: rebac.Sub("user", s.Subject),
}
rev, err := t.Relationships().Write(ctx, []rebac.Tuple{grant}, nil)
if err != nil {
	return err
}
allowed, err := t.Check(ctx, s, "viewer", object, rebac.AtLeast(rev))
```

`Check` returns `false, nil` for a denial. Handle both a denial and an
error before serving the resource. On HTTP routes,
[`Handler.RequirePermission`](http.md#permission-middleware) checks the
request's session and permission.

## Writes and account deletion

`Relationships.Write(ctx, writes, deletes)` validates additions against
the schema and applies the batch atomically. Use the exact ID of a user
in the tenant for a concrete `user:<id>` reference. A `user:*` subject
matches every authenticated user when the schema permits that wildcard.

Pass a context from `sqlstore.WithTx(ctx, tx)` to update relationships and
application data in the same transaction. Store the revision returned by
`Write` with the protected record in that transaction. After commit, use
`rebac.AtLeast(rev)` on queries for that record. Use revisions with the
tenant that issued them. With SQL, `Hooks.UserCreated` can write the new
user's relationships through the context it receives.

`t.Users().Delete(ctx, id)` deletes the user's row and credentials and
removes the tenant's live tuples that refer to the user as an object or
subject, including usersets. Use that method for accounts in a mapped
users table as well.

[Organizations](organizations.md) keep their members as tuples of the
`organization` type. Deleting an organization removes the tuples that
refer to it in the same way. `Tenant.Check` applies the policies of the
user's organizations, and `Tenant.CheckAPIKey` checks with the owner of
an [API key](organizations.md#api-keys), a user or an organization, as
the subject. `Tenant.CheckAccessToken` checks an access token of the
[OpenID Provider](openid-provider.md#access-tokens-in-the-application)
with its user, or with `client:<id>` for a client credentials token; add
a `client` type to the schema to grant clients access, and delete a
client's tuples when you delete the client. The tuple removals appear as deletions in the
tenant's history. `Relationships.Prune` discards old history.

## Query behavior

- Reads use the current schema and one relationship revision. When a schema
  changes, the queries ignore tuples the new schema no longer permits.
  `AtLeast(rev)` fails with `ErrFutureRevision` if the tenant's store has
  yet to reach that revision.
- `Relationships.CheckBulk` shares store reads and returns a result for each
  item in order. `ListObjects` finds the objects a subject can access.
  `ListSubjects` finds who can access an object and can represent wildcards
  with exceptions. `Expand` returns the tree of rewrites and tuple subjects.
  These graph queries take explicit subjects and are for trusted
  application code.
- `Relationships.Watch` streams the tenant's changes after a revision.
  Resume from the last revision whose changes you received in full.
  A watch from a pruned revision fails with `ErrRevisionExpired`.
- Data cycles cannot grant permission by themselves. An exclusion that
  depends on its own result fails with `ErrExclusionCycle` if the check
  cannot decide independently of that cycle. Evaluation limits return
  `ErrTooComplex`.

## Text schemas
```go
schema, err := rebac.ParseSchema(`
type user
type group {
	relation member: [user, group#member]
}
type doc {
	relation banned: [user]
	relation viewer: [user, group#member, user:*] but not banned
}`, nil) // a map of caveat functions, if the text declares caveats
fmt.Print(schema) // the same schema in canonical form
```
- The text maps one to one onto the Go API: `[types]` is `Direct`, a
  relation name is `Computed`, `a from b` is `TupleToUserset(b, a)`, and
  `or`, `and` and `but not` are `Union`, `Intersection` and `Exclusion`.
  Mixing operators needs parentheses. `caveat name(p type, ...)` declares
  a caveat whose function comes from the map.
- Errors are `*ParseError` values with a line and column, also for
  problems found when validating, such as an unknown relation.
- `Schema.String` writes the canonical form, which parses back to the same
  schema.
- The text and the Go API accept the same schemas. Names cannot be the
  keywords `type`, `relation`, `caveat`, `or`, `and`, `but`, `not`, `from`
  and `with`, and `NewSchema` rejects them too. Operators nest at most 64
  deep, so text allows 63 levels of parentheses.

## Caveats
```go
schema, _ := rebac.NewSchema(
	rebac.Caveat("office", func(args map[string]any) (bool, error) {
		ip, err := netip.ParseAddr(args["ip"].(string))
		return err == nil && netip.MustParsePrefix(args["cidr"].(string)).Contains(ip), err
	}, rebac.Param{Name: "cidr", Type: rebac.ParamString}, rebac.Param{Name: "ip", Type: rebac.ParamString}),
	rebac.Type("user"),
	rebac.Type("doc", rebac.Relation("viewer", rebac.Direct("user", "user with office"))),
)
// Use this schema as Config.ReBAC when setting up authent.
tuple := rebac.Tuple{
	Object: rebac.Obj("doc", "readme"), Relation: "viewer",
	Subject: rebac.Sub("user", s.Subject),
	Caveat: rebac.TupleCaveat{Name: "office", Context: `{"cidr":"10.0.0.0/8"}`},
}
_, err := t.Relationships().Write(ctx, []rebac.Tuple{tuple}, nil)
if err != nil {
	return err
}
ok, err := t.Check(ctx, s, "viewer", tuple.Object, rebac.WithContext(map[string]any{"ip": clientIP}))
```
- A caveat is a Go function of typed parameters (`ParamString`, `ParamInt`,
  `ParamBool`, `ParamTimestamp`, `ParamDuration`, `ParamStringList`); there
  is no expression language. A relation accepts tuples with a caveat only
  through an allowed type such as `"user with office"`.
- A tuple stores values for some parameters as a JSON object, which
  `Write` checks against the parameter types and stores in canonical
  form. Each value must be a JSON value of its type, never `null`: an int
  is a number without fraction or exponent, a duration is a string as
  `time.Duration.String` formats it (`"1h30m0s"`), and a timestamp is an
  RFC 3339 string in UTC as `time.RFC3339Nano` formats it. Stored values
  are read with the same rules, so a value that bypassed `Write` fails the
  check. `WithContext` supplies the others; stored values win, so a request
  cannot override them.
- A check that needs a parameter nobody supplied is conditional: it
  returns `false` with a `*MissingContextError` that names the parameters
  (`errors.Is(err, rebac.ErrMissingContext)`). It is never `true`. Unions,
  intersections and exclusions combine true, false and conditional in
  three-valued logic: a union with a true branch is true, an intersection
  with a false operand is false, anything else that depends on a
  conditional value is conditional.
- A wrong type in the context, an error or a panic in the function fails
  the check closed. `ListObjects` and `ListSubjects` include only definitive
  grants.
- Object and subject IDs may not contain `[` or `]`, which delimit the
  caveat in the tuple string format.
