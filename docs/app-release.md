# Making an app ready for tap-deploy

The app needs a workflow that builds the image on a version tag, pushes it and signs it. Use this repo's [release.yml](../.github/workflows/release.yml) as the template; usually only `context` changes.

What matters:
- **Trigger:** a pushed tag such as `v1.2.3`. A run started from a branch gets a different signature and is refused.
- **Image tag:** `1.2.3`, without the `v`. Other schemes work with `git_tag` and `image_tag` in the helper config.
- **Permissions:** `packages: write` and `id-token: write`, for the release job only.
- **Several images per app:** build and sign each in the same workflow, all with the same version.

Protect the release path, because whoever can push a tag can release: turn on 2FA for the GitHub account, and add a ruleset for tags `v*` so that only you can create them and nobody can change or delete them.

Check a release by hand:
```
cosign verify ghcr.io/alice/notes:1.2.3 --certificate-identity https://github.com/alice/notes/.github/workflows/release.yml@refs/tags/v1.2.3 --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
