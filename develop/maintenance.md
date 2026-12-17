# Upgrade the ESnet Step CA fork

This example upgrades `v0.30.2-patch.2` to `v0.31.0-patch.3`.

## 1. Start with a clean checkout

Run the commands from the fork. Check that `git status --short` shows no changes.

```sh
git status --short
git remote -v
```

If the `upstream` remote is absent, add it once.

```sh
git remote add upstream https://github.com/smallstep/certificates.git
```

## 2. Find the patches and create the branch

Fetch the Smallstep release tags and the previous ESnet tag. List the ESnet commits in the order to apply them.

```sh
git fetch --no-tags upstream tag v0.30.2 tag v0.31.0
git fetch --no-tags origin tag v0.30.2-patch.2
git log --reverse --oneline v0.30.2..v0.30.2-patch.2
git switch -c patch/v0.31.0 v0.31.0
```

## 3. Apply the patches and run the tests

Apply the server timeout patch first. Apply the async ACME finalization patch second. For each clean cherry-pick, `-x` records the source commit.

```sh
git cherry-pick -x 8c05c7f0 ec6762c8
```

If Git reports a conflict, resolve it. Stage the files you changed. Run `git cherry-pick --continue`.

Smallstep `v0.31.0` includes the go-jose v4 migration. Skip the backport from `v0.30.2-patch.3`.

Two Wire tests failed after the cherry-picks. We added a separate commit to keep Wire finalization synchronous. To reproduce the fix from the release history, run `git cherry-pick -x 8c277e64`.

```sh
go test -count=1 -short ./...
```

## 4. Publish the branch and tag

Create the tag after the tests pass. Push the branch and tag together.

```sh
git tag -a v0.31.0-patch.3 patch/v0.31.0 -m "ESnet acme-proxy patches for Step CA v0.31.0"
git push --atomic origin refs/heads/patch/v0.31.0 refs/tags/v0.31.0-patch.3
```

For the next release, list the patches with `git log --reverse --oneline v0.31.0..v0.31.0-patch.3`. Start a new branch at the new upstream tag. Apply the patches that the fork still needs. Use a new ESnet tag.
