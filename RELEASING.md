# Release process

The root module and the `redis/` and `pgx/` adapters are released together
at the same `v0.x.y` version, with their tags on one commit. The
`integration/` module is used for tests and is not tagged. Never move a
published Go module tag; publish a new version if a correction is needed.

## Regular pull requests

Add a short release note in English for user-facing changes. Internal-only
changes do not need one.

```sh
go install github.com/miniscruff/changie@v1.26.0
changie new
```

Choose Added, Changed, Fixed, or Security, and include the generated file in
`.changes/unreleased/` in the pull request. Do not assign a version yet.

## 1. Prepare the release

Choose the next `v0.x.y` version based on the public API changes and fixes,
then open one pull request that collects the release notes and points the
nested modules at the new version:

```sh
changie batch v0.2.0  # Replace with the actual version
changie merge
python3 .github/scripts/release.py prepare v0.2.0
```

`prepare` sets the root module requirement of `redis/`, `pgx/` and
`integration/` to the new version and runs `go mod tidy` in each. The version
is not published yet; the relative `replace` directives keep builds and CI
working until it is, but the adapters on `main` cannot be fetched by commit
until the release is published, so publish soon after merging. Review the
new `CHANGELOG.md` entry and merge the pull request into `main` after CI
passes.

## 2. Publish

Open **Actions → Release → Run workflow** on GitHub. Select `main` and enter
the same version used in the preparation pull request. The workflow:

1. checks the version, the `CHANGELOG.md` entry, and that every nested module
   requires the new version;
2. runs the existing CI;
3. tags `v0.x.y`, `redis/v0.x.y` and `pgx/v0.x.y` on the same commit and
   pushes them in one atomic push, then creates the GitHub Release;
4. builds each adapter from a fresh consumer module against the published
   root module.

If pushing the tags fails, no tag is published, and the workflow can be run
again. If the tags are pushed but creating the GitHub Release fails, **rerun
the same workflow**; it creates the Release without moving the tags.

If the last step fails, the modules are already published. Fix the problem
and release a new patch version.

## Verify the published modules

```sh
release_check_dir=$(mktemp -d)
cd "$release_check_dir"
go mod init example.com/authent-release-check
GOPROXY=proxy.golang.org go get github.com/tohshi/authent@v0.2.0 github.com/tohshi/authent/redis@v0.2.0 github.com/tohshi/authent/pgx@v0.2.0
```

Replace the example versions with the release version and check the tags
and GitHub Release notes after all three modules resolve.
