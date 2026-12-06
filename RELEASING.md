# Releasing AgentID

This document describes how the reference packages are versioned and published.
Publishing is **manual and gated**: nothing is uploaded to a registry until a
maintainer pushes a version tag and approves the registry-specific environments.

## Packages

| Package | Registry | Source |
| --- | --- | --- |
| `agentid-core` | PyPI | `sdks/python` |
| `agentid-mcp` | PyPI | `middleware/mcp-python` |
| `agentid-core` | npm | `sdks/typescript` |
| `agentid-mcp` | npm | `middleware/mcp-ts` |

All four packages share one version number so that a release is unambiguous.

## One-time setup

Before the first release, a maintainer must:

1. **Create the `release-core` and `release-mcp` environments** in the
   repository settings and add required reviewers. The workflow will not
   publish without approval.
2. **Configure PyPI Trusted Publishing** for `agentid-core` using
   `release-core`, and for `agentid-mcp` using `release-mcp`, pointing at this
   repository. No PyPI API token is stored in the repository.
3. **Add an `NPM_TOKEN` secret** with publish rights and 2FA bypass enabled for
   the `agentid-core` and `agentid-mcp` packages.
4. **Confirm package ownership.** Registry availability checks are not proof of
   ownership. Verify that the maintainer account can publish each name before
   tagging.

## Release steps

1. Update the version in all four manifests and in the `__version__` /
   `VERSION` constants:

   - `sdks/python/pyproject.toml`
   - `middleware/mcp-python/pyproject.toml`
   - `sdks/typescript/package.json`
   - `middleware/mcp-ts/package.json`
   - `sdks/python/agentid/__init__.py`
   - `middleware/mcp-python/agentid_mcp/__init__.py`
   - `sdks/typescript/src/index.ts`
   - `middleware/mcp-ts/src/index.ts`

2. Move the `Unreleased` entries in [CHANGELOG.md](CHANGELOG.md) into a new
   version section with the release date.

3. Run the full local validation from [CONTRIBUTING.md](CONTRIBUTING.md).

4. Commit, then tag and push:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

5. Approve the `release-core`, `release-mcp`, and npm `release` environments when
   the workflow pauses for review.

6. Verify the published artifacts:

   ```sh
   pip install agentid-core==0.1.0 agentid-mcp==0.1.0
   npm view agentid-core version
   npm view agentid-mcp version
   ```

## Local dependency rewriting

The TypeScript middleware links `agentid-core` with a local `file:` path so that
CI and local development work before the first publish. The release workflow
rewrites that entry to `^<version>` inside the packed tarball, so consumers
installing `agentid-mcp` from npm resolve `agentid-core` from the registry.

If you pack the middleware by hand, apply the same rewrite or the published
tarball will contain an unusable `file:` dependency.

## Dry run

The workflow can be started manually from the Actions tab with **dry-run**
enabled. In that mode it builds, tests, and validates both distribution sets but
skips publishing.

## Rollback

Registries do not allow re-uploading a version that already exists. If a release
is broken:

- **PyPI**: yank the affected release and publish a patch version.
- **npm**: deprecate the affected version and publish a patch version.
- **GitHub**: mark the release as a pre-release and note the issue in the
  changelog.

Never delete a published version that downstream users may already depend on.
