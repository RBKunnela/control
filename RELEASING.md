# Releasing

`.github/workflows/release.yml` builds, signs and publishes every release.
Laptops upload no assets. Before `1.0`, release every one to three changes.
From `1.0`, release Mondays, with urgent fixes out of turn. Each release
requires a non-author to review all changes since the last release
([ADR-0052](docs/adr/0052-a-change-is-gated-on-its-pull-request.md)).

## Cutting a release

1. Match `docs/status.md` to candidate command and test runs. Move built
   work from `planned`. Promote `experimental` only when every
   [ADR-0104](docs/adr/0104-a-component-is-promoted-by-a-checklist-whose-evidence-the-gate-resolves.md)
   checklist item has evidence and a reviewer confirms each test asserts its
   item. Otherwise name the blocking item. Record proof and remaining limits.
2. Update `README.md`, `site/index.html` and affected pages to match.
   Remove delivered roadmap/backlog tasks. Keep unfinished tasks `planned`.
   Run `make docs-gen`.
3. Add `## [X.Y.Z] - YYYY-MM-DD` to `CHANGELOG.md` from
   `scripts/release-notes.sh vX.Y.Z`. Missing, undated or empty notes block
   release. Use Python's `1.2.3rc1` format in `clients/python/pyproject.toml`
   and run `uv lock` there.
4. Run `scripts/gate-commit.sh` on the commit's export with empty caches.
   Run `make release-snapshot` and `make check-demo-archive` on that commit.
   The admin pushes to `main`. Tag after CI and Security pass.
5. Tag the commit and push:

   ```sh
   version=X.Y.Z
   git tag -a "v${version}" -m "Guardana Control ${version}"
   git push origin "v${version}"
   ```

6. In Review deployments, approve Release (`release`), then upload (`pypi`).
   Only maintainers or admins may push `v*` tags or approve.
7. After publication, set `"released"` in `docs/docs.json`, regenerate and
   open a pull request. Verify live version, labels and links. The website
   names it only then.

Use `X.Y.Z`, with preview suffixes like `-rc.1`.

## What the workflow does

1. Drafts with `scripts/draft-release.sh` if no release exists.
2. Builds `guardana-gateway` and `guardana-control` for Linux and macOS on
   amd64 and arm64. `checksums.txt` lists each platform's combined archive
   and demo archive with the server. Both have CycloneDX bills of materials.
3. Cosign signs checksums keylessly. Its certificate names the workflow and
   tag.
4. Pushes only the nonroot gateway to `ghcr.io/guardana/control-gateway`
   as `sha-<commit>` for linux/amd64 and linux/arm64. Uploads to the draft.
5. Scans all archive and image binaries with `govulncheck -mode=binary`
   (`scripts/scan-binaries.sh`).
6. Runs the demo without Go on `PATH`. Attests all files. Signs and attests
   the image.
7. Verifies downloads and image. Adds its version tag. Publishes the draft
   with the image digest.
8. Builds and attests Python client files. After publication, a separately
   rerunnable job uploads and rereads them on PyPI.

Known-vulnerable symbols, even unused, and unavailable scans block release.
Release requires `main`'s head to pass CI, Security and the newest CodeQL
analysis. Image tagging and Publish recheck this.
Package upload checks only the tagged commit's runs.
Pre-Publish failures leave at most a draft and staging/version image tags.
Delete them, fix the cause and release the next version. Publish specifies
the tag and requires one draft with exactly the verified files.
Failed checks keep it in draft. Publish reads back published files, tag and
notes. On mismatch, the release stays public. Publish prints steps for
withdrawal and the next release or manual note fixes.

## A dry run

Run from `main` with the intended tag to check gate and notes, build and scan
unsigned `0.0.0-snapshot.<commit>` archives and image, run the image and demo,
and publish only the Python client to TestPyPI as `X.Y.Z.dev<run>`.
`make release-snapshot` and `make scan-binaries` build and scan locally with
Docker, skipping gate and notes.

## A tag never moves

Never delete, move or reuse published tags or replace release files.
Name broken releases in the next version's changelog.

## Checking a download

For `v0.1.0-alpha`, download the archive, `checksums.txt` and
`checksums.txt.sigstore.json`.

```sh
sha256sum --ignore-missing -c checksums.txt

cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/guardana/control/.github/workflows/release.yml@refs/tags/v0.1.0-alpha" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify guardana-control_0.1.0-alpha_linux_amd64.tar.gz \
  --repo guardana/control \
  --cert-identity "https://github.com/guardana/control/.github/workflows/release.yml@refs/tags/v0.1.0-alpha" \
  --source-ref refs/tags/v0.1.0-alpha --deny-self-hosted-runners
```

On macOS, use `shasum -a 256 --ignore-missing -c checksums.txt`.
Signature and attestation bind the archive to the workflow and tag.

## Checking the image

Writers can overwrite registry tags or release notes. Verify the `vX.Y.Z`
notes' digest with cosign v3 or later. It signs only the index.

```sh
tag=vX.Y.Z
image=ghcr.io/guardana/control-gateway@sha256:<the digest in the release notes>

cosign verify "$image" \
  --certificate-identity "https://github.com/guardana/control/.github/workflows/release.yml@refs/tags/${tag}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://$image" \
  --repo guardana/control \
  --cert-identity "https://github.com/guardana/control/.github/workflows/release.yml@refs/tags/${tag}" \
  --source-ref "refs/tags/${tag}" --deny-self-hosted-runners
```
