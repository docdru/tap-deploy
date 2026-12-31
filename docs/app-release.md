# Making an app ready for tap-deploy

The app needs a workflow that builds the image on a version tag, pushes it and signs it. Use this repo's [release.yml](../.github/workflows/release.yml) as the template; usually only the images in `matrix` change.

What matters:
- **Trigger:** a pushed tag such as `v1.2.3`. A run started from a branch gets a different signature and is refused.
- **Image tag:** `1.2.3`, without the `v`. Other schemes work with `git_tag` and `image_tag` in the helper config.
- **Permissions:** `packages: write` and `id-token: write`, for the release job only.
- **Not callable:** no `workflow_call` in the release workflow. Its signature would name your workflow even when another repo runs it. tap-deploy also checks the repo and the trigger, and refuses such a run.
- **Release notes:** tap-deploy shows the text of the GitHub release for the tag. The `notes` job in the template creates that release from the titles of the merged pull requests; edit the text on GitHub whenever you like. It is public, and it is a job of its own because it may write to the repo and so must not be able to sign.
- **Several images per app:** build and sign each in the same workflow, all with the same version. Sign the name with each image, as the template does: `-a "image=ghcr.io/alice/notes"`, exactly as in `images` in the helper config. Without it, a hostile registry could swap your images, because the signature doesn't say which is which. tap-deploy compares the name whenever there is one.
- **Copies:** tap-deploy refuses an image whose signed name differs from the one in `images`, so an image that you copy to another registry needs a signature with its new name.
- **Compose file:** no `include` or `extends`, and no `COMPOSE_FILE` in `.env`.

Protect the release path, because whoever can push a tag can release: turn on 2FA for the GitHub account, and add a ruleset for tags `v*` so that only you can create them and nobody can change or delete them.

Check a release by hand:
```
cosign verify ghcr.io/alice/notes:1.2.3 --certificate-identity https://github.com/alice/notes/.github/workflows/release.yml@refs/tags/v1.2.3 --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository alice/notes --certificate-github-workflow-trigger push
```
