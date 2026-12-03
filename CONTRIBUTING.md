# Contributing to authent

Thanks for your interest in improving authent. This is a security-sensitive
library, so changes are reviewed with correctness and safety first.

> **Found a vulnerability?** Do not open a public issue or pull request.
> Follow [SECURITY.md](SECURITY.md) instead.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree
  on the approach before you spend time on it.
- Check [FEATURES.md](FEATURES.md). Items listed as out of scope are unlikely
  to be accepted.

## Ground rules

- **Dependencies.** Direct requirements in the root module are limited to
  `golang.org/x/*`; CI checks that compiled dependencies follow this policy.
  `sqlstore` uses `database/sql` without a driver; SQL drivers appear only in
  the `integration/` test module, and third-party clients only in nested
  modules such as `redis/`. Pull requests that add another direct
  requirement to the root `go.mod` will not be merged.
  Cryptographic formats such as JWS and JWK are implemented here on top of
  `crypto/*`.
- **Fail closed.** When in doubt, reject. Ambiguous input, unknown parameters
  and store errors must never result in a successful authentication or a
  granted permission.
- **Errors.** Rejections are `*authent.Error` values that wrap one of the
  error kinds, such as `authent.ErrUnauthenticated`, and carry a `Code`
  that is safe to show clients. Infrastructure failures (store, network)
  must wrap none of the kinds.
- **Tenants.** Every store operation takes a tenant, and data of one tenant
  must never be visible from another. The conformance suites test it.
- **Tests.** Every behavior change needs a test. Security checks need a test
  that proves the bad input is rejected. Prefer RFC test vectors or vectors
  from an independent implementation where they exist.
- **Docs.** Update `README.md` and `FEATURES.md` when you change public
  behavior. All code, comments and docs are written in English.
- **Release notes.** For a user-facing change, add a Changie fragment with a
  short description of its effect. Internal-only changes do not need one.

## Development

Requires the Go version declared in `go.mod`.

```
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go test -race ./...
GOARCH=386 go test ./...  # 32-bit int; needs linux or windows
scripts/fuzz.sh           # every fuzz target, FUZZTIME each (default 15s)
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

When you change a workflow, also run
`go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12` and
`pipx run zizmor==1.32.0 .github/workflows`.

`sqlstore` is tested against real databases from the `integration/`
module, so the drivers stay out of the root module. SQLite runs in
process; the PostgreSQL and MySQL tests skip when their database is not
configured. To run them:

```
docker run -d --name authent-pg -e POSTGRES_PASSWORD=authent -e POSTGRES_DB=authent -p 55432:5432 postgres:17
docker run -d --name authent-mysql -e MYSQL_ROOT_PASSWORD=authent -e MYSQL_DATABASE=authent -p 53306:3306 mysql:8.4
export AUTHENT_POSTGRES_DSN='postgres://postgres:authent@localhost:55432/authent?sslmode=disable'
export AUTHENT_MYSQL_DSN='root:authent@tcp(localhost:53306)/authent?parseTime=true'
docker run -d --name authent-redis -p 56379:6379 redis:8
export AUTHENT_REDIS_URL=redis://localhost:56379/0
export AUTHENT_REQUIRE_INTEGRATION=1   # fail instead of skip when a database is missing
(cd integration && go test -race ./...)
(cd pgx && go test -race ./...)
(cd redis && go test -race ./...)
```

Integration runs with `AUTHENT_REQUIRE_INTEGRATION=1` in CI. For pull requests
and pushes to `main`, CI selects checks from the changed paths.

| Change | Checks |
| --- | --- |
| Root Go code or module files | Root tests, Go lint, fuzz, integration, and adapter consumer builds |
| Root Go tests or fixtures | Root tests, Go lint, and fuzz |
| `pgx/` or `redis/` | Integration and adapter consumer builds |
| `integration/` | Integration |
| Go module or workspace manifests and checksums | Dependency review on pull requests, in addition to the relevant Go checks |
| Workflow files or zizmor configuration | Workflow lint |
| Release workflow or release scripts | CI and release tooling tests |
| Documentation or changelog notes | Change detection only |

The [CI rules](.github/scripts/ci_scope.py) also cover lint configuration,
the fuzz runner, and the adapter consumer script. The root `go.mod` also
selects workflow lint because it sets the Go version. Changes to the rules or
the CI workflow run the full suite, as do nightly builds and release CI.

## Adapter modules

Use `bash .github/scripts/check-adapter-consumer.sh <redis|pgx> --local` to
build an adapter from a separate consumer module against the current root
checkout. See [RELEASING.md](RELEASING.md) for publishing the adapters.

## Commit messages

We follow the [Go project's convention](https://go.dev/wiki/CommitMessage).

```
jwt: reject tokens whose kid header is empty

An empty kid matched every key in a JWKS that had no kid, which let a
token be verified against an unintended key when the set contained
keys for several algorithms.

Fixes #42
```

- **First line:** `<prefix>: <summary>`
  - The prefix is the package directory you changed (`authhttp`,
    `sqlstore`, `store`, `storetest`, `rebac`, `internal/jwt`, ..., or
    `authent` for the root package).
    Use a comma-separated list for a few packages (`jwt, oidc: ...`) and
    `all:` for repository-wide changes. For non-code changes use the file
    or directory (`README:`, `.github:`, `CONTRIBUTING:`).
  - The summary is lowercase, written so that it completes the sentence
    "This change modifies authent to ___", and has no trailing period.
  - Keep the whole line under about 72 characters.
- **Body:** separated by a blank line and wrapped at 72 columns. Explain
  *why* the change is needed and what the trade-offs are. The diff already
  shows *what* changed.
- **References:** put `Fixes #N` or `Updates #N` on their own line at the end.

To get the template in your editor:

```
git config commit.template .gitmessage
```

## Pull requests

- Keep each pull request focused on one change.
- Pull requests are squash-merged, so the PR title and description become
  the commit message. Write them in the format above.
- Make sure CI is green before requesting review.
- For user-facing changes, install Changie with
  `go install github.com/miniscruff/changie@v1.26.0` and run `changie new`.
  Choose Added, Changed, Fixed, or Security. Commit the generated file in
  `.changes/unreleased/` with the PR. Release versions are chosen separately
  by the maintainer; the fragment does not need a version number.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
