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
- **Release notes:** shown before you confirm an update, for every version since the running one. The web page reads them from the app's public GitHub repo without a login and shows them as plain text. They are not signed, and updates work without them.
- **Safety net:** the database files are copied first. If the new version doesn't start, the old one and its data come back, also after a crash or power cut in the middle.
- **Go back:** returns to the version before, with today's data.
- **Logs and restart** for any listed app, also ones without updates.
- **Version hint** for apps that others build: the page shows when a new version is out, with a link to its release notes. A container on a tag like `latest` is recognised by its image digest. The update stays manual, since such apps often need their own steps or a matching database version.
- **Daily check:** the helper asks the registries for new versions once a day and when it starts.

## What an attacker gets

| Break-in at | Can do | Can't do |
|---|---|---|
| Web page | Restart listed apps, read their logs, install the newest signed release, go back one version, all a few times per hour | Run commands, choose images, touch other containers or files |
| Image registry | Hide a new release, so that you stay on the old one | Install a changed or older image |
| An app's container | Nothing through tap-deploy: links planted in its data folder are refused | Reach the helper |
| Your GitHub account | Publish a signed release, which you would then have to install yourself | Install it without the page |
| The helper | Everything: with Docker it is as powerful as root | |

Logs can contain private data. List only apps whose logs you want on your phone. The helper never updates itself.

## Limits
- One host, one admin group, stable versions with three numbers only. The hint can't see whether the maker calls a version a beta, so check the release notes; `below` hides a whole series.
- Database copies are for SQLite or other plain files. For a database server, leave `backup` out and dump it yourself.
- Going back after a database change may not work; the copy from before each of the last five updates is in the state folder (`backups`). When a change is undone, the data it replaces is kept there too.
- Compose files with `include` or `extends`, and `COMPOSE_FILE` in `.env`, are refused: the helper checks that only root can change the files it uses. An app without updates can name its compose files with `files`.
- tap-deploy writes `compose.override.yml` next to your compose file to pin the image. It takes precedence over the image in the compose file.

Setup: [docs/install.md](docs/install.md). Signing your app's releases: [docs/app-release.md](docs/app-release.md).

## Tests
```
sudo pytest
sudo python3 tests/e2e.py
```
The second needs Docker, cosign and internet. It updates a real signed public image, and also tries a wrong signer and a version that doesn't start.
