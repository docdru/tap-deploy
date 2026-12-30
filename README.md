# tap-deploy

A small page for your phone to update, restart and read the logs of your own Docker Compose apps, built so that breaking into the page gains little.

```
phone ── https ── reverse proxy ── web page ── Unix socket ── helper ── docker, cosign
                                   (container, no root,       (container, controls
                                    no Docker access)          Docker, fixed actions)
```

## What it does
- **Login:** OpenID Connect (made for [Authelia](https://www.authelia.com)), one admin group, second factor required. Changes need the password entered in the last 10 minutes (Authelia 4.39 asks for the second factor only when its own session starts).
- **Update:** installs only the newest `x.y.z` release, and only if the app's own GitHub release workflow signed exactly that version. The image is pinned by digest.
- **Unsigned updates**, only for apps where you switch them on: many makers don't sign their images. Such an app gets the newest version, pinned by digest, once the helper has known exactly this image for 3 days (`wait_days`). See [below](#apps-without-a-signature).
- **Release notes:** shown before you confirm an update, for every version since the running one. The web page reads them from the app's public GitHub repo without a login and shows them as plain text. They are not signed, and updates work without them.
- **Safety net:** the database files are copied first. If the new version doesn't start, the old one and its data come back, also after a crash or power cut in the middle.
- **Go back:** returns to the version before. You choose whether today's data stays, or the database also goes back to the copy from when that version last ran. Today's data is copied first, so you can go forward again with it.
- **Logs and restart** for any listed app, also ones without updates.
- **Version hint** for apps that others build: the page shows when a new version is out, with a link to its release notes. A container on a tag like `latest` is recognised by its image digest. The update stays manual, since such apps often need their own steps or a matching database version.
- **Daily check:** the helper asks the registries for new versions once a day and when it starts.

## What an attacker gets

| Break-in at | Can do | Can't do |
|---|---|---|
| Web page | Restart listed apps, read their logs, install the newest signed release, or an unsigned one after its wait and without anyone having looked at it, go back one version, also with its old data (which can bring back a removed user or an old password in that app), all a few times per hour | Remove the copies of replaced data, run commands, choose images, touch other containers or files |
| Image registry | Hide a new release, so that you stay on the old one. For an unsigned app: offer a changed image as a new version | Install a changed or older image of a signed app |
| The maker of an unsigned app, such as a hacked account | Publish a bad version. If nobody notices before you install it, it runs with that app's data and rights | Skip the wait, or install it without the page |
| An app's container | Nothing through tap-deploy: links planted in its data folder are refused | Reach the helper |
| Your GitHub account | Publish a signed release, which you would then have to install yourself | Install it without the page |
| The helper | Everything: with Docker it is as powerful as root | |

Logs can contain private data. List only apps whose logs you want on your phone. The helper never updates itself.

## Apps without a signature
With `unsigned = true` instead of `workflow`, nothing proves that an image comes from its maker. That is the same trust as `docker compose pull`. The rest stays: the database copy, the health check, going back, and the refusal of older versions. The wait gives others time to notice a hacked release:
- It counts from when the helper first saw the image, not from a date that the maker's account or the registry could fake. So it also starts when you add the app.
- It starts again when the tag leads to a different image, and the page then says so.
- It starts again when the helper couldn't see the version for more than 36 hours, such as while the server or the registry was off.
- It starts again with each newer version. A version that needed a quick fix is skipped, but so is a security fix for up to 3 days: install an urgent one by hand.

The wait hardly helps against a hacked registry: that could show the bad image to your server only, so that nobody else notices.

Use it only for apps that you would update without looking at the image anyway, and prefer a signature where there is one.

## Limits
- One host, one admin group, stable versions with three numbers only. The hint can't see whether the maker calls a version a beta, so check the release notes; `below` hides a whole series.
- Database copies are for SQLite or other plain files. For a database server, leave `backup` out and dump it yourself.
- Going back with today's data may not work after a database change. Going back with the old data loses what was entered since then, and covers only the files in `backup`, not others such as uploads.
- The copy from before each of the last five updates is in the state folder (`backups`). Data that you replaced by going back is kept there for 30 days, in `replaced`. Older ones go at the next change. After six times in 30 days the helper refuses, until you remove copies there. [Putting a copy back by hand](docs/install.md#putting-back-data-by-hand).
- A change needs free disk space of about three times the size of the files in `backup`. The helper checks that before it stops the app. When a change is undone, the data it replaces is kept there too.
- Compose files with `include` or `extends`, and `COMPOSE_FILE` in `.env`, are refused: the helper checks that only root can change the files it uses. An app without updates can name its compose files with `files`.
- tap-deploy writes `compose.override.yml` next to your compose file to pin the image. It takes precedence over the image in the compose file.

Setup: [docs/install.md](docs/install.md). Signing your app's releases: [docs/app-release.md](docs/app-release.md).

## Tests
```
sudo pytest
sudo python3 tests/e2e.py
```
The second needs Docker, cosign and internet. It updates a real signed public image, and also tries a wrong signer and a version that doesn't start.
