# Release process

Publish the root module first, then the `redis/` and `pgx/` adapters at the
same version. The `integration/` module is used for tests.
The current release workflow supports `v0.x.y` versions. Never move a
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

## 1. Prepare the root module

1. Choose the next `v0.x.y` version based on the public API changes and fixes.
2. Collect the release notes into a versioned file and `CHANGELOG.md`.

   ```sh
   changie batch v0.2.0  # Replace with the actual version
   changie merge
   ```

3. Leave the adapter dependency bumps for the preparation PR after the core
   tag is published.
4. Review the new `CHANGELOG.md` entry and merge the pull request into `main`
   after CI passes.

## 2. Publish the root module

Open **Actions → Release → Run workflow** on GitHub. Select `main`, set
`phase` to `core`, and enter the same `v0.x.y` version used in the preparation
pull request. The workflow checks the version and changelog, runs the existing
CI, then creates the `v0.x.y` tag and GitHub Release.

If the tag is created but creating the GitHub Release fails, **rerun the same
workflow**. It retries Release creation without moving the tag.

## 3. Prepare the adapters

Set the root module requirement in each adapter to the published root
version. Keep the relative `replace` directives for development.

```sh
for adapter in redis pgx; do
  (cd "$adapter" && go mod edit -require=github.com/tohshi/authent@v0.1.0 && go mod tidy)
  bash .github/scripts/check-adapter-consumer.sh "$adapter"
done
(cd integration && go mod tidy)
```

Replace the example version with the current release version. The consumer
checks fetch the published root module. Merge the dependency bumps after
CI passes.

## 4. Publish each adapter

Run **Actions → Release → Run workflow** with `phase` set to `redis`, then
run it with `phase` set to `pgx`. Select `main` and use the same version
as the core release. Each run checks the published dependency, runs CI,
creates the module tag, and adds it to the root GitHub Release.

Rerun the corresponding phase if updating the GitHub Release fails after
tagging. It retries the update using the existing tag.

## Verify the published modules

```sh
release_check_dir=$(mktemp -d)
cd "$release_check_dir"
go mod init example.com/authent-release-check
GOPROXY=proxy.golang.org go get github.com/tohshi/authent@v0.1.0 github.com/tohshi/authent/redis@v0.1.0 github.com/tohshi/authent/pgx@v0.1.0
```

Replace the example versions with the release version and check the tags
and GitHub Release notes after all three modules resolve.
