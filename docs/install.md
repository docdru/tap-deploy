# Installing tap-deploy

Placeholders: `updates.example.org` (this page), `auth.example.org` (Authelia), `OWNER` (this repo's owner). Commands run as root on the server. Needs Docker with Compose v2 on x86-64, nginx and Authelia (tested with 4.39).

## 1. Files
Everything lives in `/opt/tap-deploy`. Set the owner and the version you install, and keep this shell open for step 2:
```bash
OWNER=alice
VERSION=1.2.1
umask 022
mkdir -p /opt/tap-deploy/config && cd /opt/tap-deploy
install -d -m 700 state
for f in compose.yml helper.toml.example web.toml.example; do curl -fLO "https://raw.githubusercontent.com/$OWNER/tap-deploy/v$VERSION/deploy/$f"; done
install -m 600 helper.toml.example helper.toml
install -m 644 web.toml.example config/web.toml
install -o 8010 -g 8010 -m 400 /dev/null config/client.secret
sed -i "s|/OWNER/|/$OWNER/|" compose.yml
```
- `helper.toml`: your apps
- `config/web.toml`: the address of this page and of Authelia

The web page runs as UID 8010, and the helper answers only that UID and root. Make sure nobody else on the server has it; this must print nothing:
```bash
getent passwd 8010; getent group 8010
```

## 2. Check the signatures
This checks that this repo's release workflow signed exactly this version of each image, and writes the digests of both images into the compose file. cosign itself is pinned by its digest:
```bash
for i in tap-deploy tap-deploy-helper; do
  d=$(docker run --rm ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d verify "ghcr.io/$OWNER/$i:$VERSION" -a "image=ghcr.io/$OWNER/$i" --certificate-identity "https://github.com/$OWNER/tap-deploy/.github/workflows/release.yml@refs/tags/v$VERSION" --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository "$OWNER/tap-deploy" --certificate-github-workflow-trigger push | grep -o 'sha256:[0-9a-f]\{64\}' | sort -u)
  if [ ${#d} = 71 ]; then sed -i "s|/$i@sha256:[A-Za-z0-9_]*|/$i@$d|" compose.yml && echo "$i: ok, $d"; else echo "$i: NOT VERIFIED, stop here"; fi
done
```
Both lines must say `ok`.

## 3. Authelia
Create a client secret:
```bash
docker run --rm docker.io/authelia/authelia:4.39 authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72 --random.charset rfc3986
```
The digest goes into Authelia, the random password into `/opt/tap-deploy/config/client.secret`. In `configuration.yml` under `identity_providers: oidc:`
```yaml
    authorization_policies:
      admins:
        default_policy: 'deny'
        rules:
          - policy: 'two_factor'
            subject: 'group:admins'
    clients:
      - client_id: 'tap-deploy'
        client_name: 'Updates'
        client_secret: '$pbkdf2-sha512$...'
        public: false
        authorization_policy: 'admins'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris: ['https://updates.example.org/callback']
        scopes: ['openid', 'profile', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        id_token_signed_response_alg: 'RS256'
        userinfo_signed_response_alg: 'none'
        token_endpoint_auth_method: 'client_secret_basic'
```
Add to existing `authorization_policies` and `clients` blocks instead of repeating them. Restart Authelia.

## 4. Start
List your apps in `helper.toml`, then check it:
```bash
nano helper.toml
docker compose run --rm helper python3 -I /usr/local/sbin/tap_deploy_helper.py /opt/tap-deploy/helper.toml --check
```
Every app should say `ok`. `not owned by root` means someone other than root could edit that app's compose file and so take over the server: `chown root:root` and `chmod go-w` the file and its folder.

Apps whose maker doesn't sign the images can be updated too, if you switch it on for each with `unsigned = true`. Read [what that means](../README.md#apps-without-a-signature) first.

An app on a tag like `latest` may show no version. Look it up and set `starting_version`, otherwise its updates stay off: tap-deploy can't rule out that the "new" version is an older one.

```bash
nano config/web.toml
nano config/client.secret
docker compose up -d
docker compose ps
```
- **Apps outside `/opt`:** add their folder to the helper's `volumes`, with the same path on both sides. Every folder above it must belong to root and be writable only by root. The helper can't see those folders from its container, so check them yourself with `namei -l /path/to/app`. Home folders are not suitable: whoever owns one can swap the app inside it.
- **Encrypted disk:** if `/opt` is unlocked by hand after a reboot, neither container starts before that. Run `docker compose -f /opt/tap-deploy/compose.yml up -d` after unlocking.

## 5. nginx
`/etc/nginx/sites-available/updates.example.org`:
```nginx
limit_req_zone $binary_remote_addr zone=tap_deploy_login:1m rate=10r/m;

server {
    listen 80;
    server_name updates.example.org;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:8095;
        proxy_set_header Host $host;
        proxy_read_timeout 90s;
    }

    location ~ ^/(login|callback)$ {
        limit_req zone=tap_deploy_login burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8095;
        proxy_set_header Host $host;
    }
}
```
```bash
ln -s /etc/nginx/sites-available/updates.example.org /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
certbot --nginx -d updates.example.org
```
`limit_req` slows down requests that make tap-deploy ask Authelia, since anyone can send those without a login.

tap-deploy sends its own security headers, except `Strict-Transport-Security`. If your site adds the same ones, hide one copy with `proxy_hide_header`.

## 6. Check
1. Log in as an admin with the second factor: the app list appears.
2. Log in as someone outside the admin group: refused.
3. Wait 10 minutes, tap Restart: Authelia asks for the password again and then for Accept. Authelia 4.39 does not repeat the second factor here; it is required when its own session starts. Keep that session short (`session: expiration` and `inactivity`) if you want the second factor more often.
4. Restart a harmless app and look at `docker logs tap-deploy-helper`: the action and the user are logged.

"Login refused" for an admin: `docker logs tap-deploy` gives the reason. `made without a second factor` means Authelia didn't report `mfa` in the login.

Someone you remove from the admin group stays logged in until their session ends, at most 8 hours. To end all sessions at once: `docker restart tap-deploy`.

## After a crash or power cut
If an update was cut off, the helper repairs it when it starts: it starts the new version and keeps it if it runs well, otherwise the old one comes back with its data from before the update. The data that this replaces is kept first, and the page names the folder. The page shows what it did. If that fails too, the app's page says so and "Go back" tries again.

A restart of Docker or of the server also stops the helper. An update that is running at that moment is repaired the same way at the next start.

Don't change the `backup` list of an app while its change is unfinished. The helper then refuses to put data back and says what the list was.

## Putting back data by hand
The page only offers the copy from when the previous version last ran. All others are in `state/backups/APP`: `update` and `rollback` hold copies from before a change, `replaced` holds data that made room for older data (deleted at the next change after 30 days), and `undone` holds data from changes that were undone. The folder names tell the change and the time.

The files in a copy are numbered in the order of the `backup` list: `0` is the first file, `0-wal`, `0-journal` and `0-shm` belong to it, `1` is the second. To put back the first file, here `data/app.db`, run as root:

```
cd /opt/APP
docker compose stop
mkdir -m 700 /root/APP-before
mv data/app.db* /root/APP-before/
cp -p /opt/tap-deploy/state/backups/APP/replaced/CHANGE/TIME/0 data/app.db
```

If the copy has a `0-wal` or `0-journal`, copy it the same way to `data/app.db-wal` or `data/app.db-journal`: the data is incomplete without it. `0-shm` isn't needed. Then start the app:

```
docker compose up -d
```

`cp -p` keeps the owner. Use the version of the app that the data came from, or a newer one.

## Updating tap-deploy itself
- **Helper:** only on the server, never from the page. Set `OWNER` and `VERSION`, repeat step 2 in `/opt/tap-deploy`, then `docker compose up -d helper`. A running update is finished first.
- **Web page:** the same way, or list it as an app like any other, with the service `tap-deploy` and the workflow `OWNER/tap-deploy/.github/workflows/release.yml`. It disconnects for a moment while it replaces itself. From the first update on, `compose.override.yml` sets its version.

Read the release notes first: they say if both need to be updated together.
