# Installing tap-deploy

Placeholders: `updates.example.org` (this page), `auth.example.org` (Authelia), `OWNER` (this repo's owner). Commands run as root on the server. Tested pieces: Python 3.11 or newer, Docker with Compose v2, nginx, Authelia 4.39.

## 1. cosign
```bash
cd "$(mktemp -d)"
curl -fLO https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64
echo "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe  cosign-linux-amd64" | sha256sum -c && install -m 755 cosign-linux-amd64 /usr/local/bin/cosign
```
It must print `cosign-linux-amd64: OK`. This checksum is for x86-64 and is compared in this repo's CI with the binary that Sigstore's own installer verifies.

## 2. Helper
The web page runs as UID 8010, and the helper answers that UID. Make sure nobody else on the server has it; this must print nothing:
```bash
getent passwd 8010; getent group 8010
```
From a checkout of the release you want:
```bash
install -m 755 helper/tap_deploy_helper.py /usr/local/sbin/tap_deploy_helper.py
install -m 644 deploy/tap-deploy-helper.service /etc/systemd/system/
install -m 644 deploy/tap-deploy.tmpfiles.conf /etc/tmpfiles.d/tap-deploy.conf
install -d -m 700 /etc/tap-deploy
install -m 600 deploy/helper.toml.example /etc/tap-deploy/helper.toml
systemd-tmpfiles --create /etc/tmpfiles.d/tap-deploy.conf
nano /etc/tap-deploy/helper.toml
```
List your apps, then check:
```bash
python3 -I /usr/local/sbin/tap_deploy_helper.py /etc/tap-deploy/helper.toml --check
```
Every app should say `ok`. `not owned by root` means someone other than root could edit that app's compose file and so take over the server: `chown root:root` and `chmod go-w` the file and its folder.

An app on a tag like `latest` shows no version. Look it up and set `starting_version`, otherwise its updates stay off: tap-deploy can't rule out that the "new" version is an older one.

If your compose files are not under `/opt`, adjust `ReadWritePaths` in the service.

```bash
systemctl daemon-reload
systemctl enable --now tap-deploy-helper
systemctl status tap-deploy-helper --no-pager
```
The helper starts and stops together with Docker.

## 3. Authelia
Create a client secret:
```bash
docker run --rm docker.io/authelia/authelia:4.39 authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72 --random.charset rfc3986
```
The digest goes into Authelia, the random password into step 4. In `configuration.yml` under `identity_providers: oidc:`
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

## 4. Web page
```bash
install -d /opt/tap-deploy/config
install -m 644 deploy/compose.yml /opt/tap-deploy/compose.yml
install -m 644 deploy/web.toml.example /opt/tap-deploy/config/web.toml
install -o 8010 -g 8010 -m 400 /dev/null /opt/tap-deploy/config/client.secret
nano /opt/tap-deploy/config/client.secret
nano /opt/tap-deploy/config/web.toml
```
Check the signature of the web image before it runs. Put the version you install in both places:
```bash
cosign verify ghcr.io/OWNER/tap-deploy:1.0.0 --certificate-identity https://github.com/OWNER/tap-deploy/.github/workflows/release.yml@refs/tags/v1.0.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository OWNER/tap-deploy --certificate-github-workflow-trigger push | grep -o 'sha256:[0-9a-f]*' | sort -u
```
It prints one digest. Put it into the `image:` line of the compose file, then start:
```bash
nano /opt/tap-deploy/compose.yml
cd /opt/tap-deploy && docker compose up -d
```

## 5. nginx
`/etc/nginx/sites-available/updates.example.org`:
```nginx
server {
    listen 80;
    server_name updates.example.org;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:8095;
        proxy_set_header Host $host;
        proxy_read_timeout 90s;
    }
}
```
```bash
ln -s /etc/nginx/sites-available/updates.example.org /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
certbot --nginx -d updates.example.org
```
tap-deploy sends its own security headers, except `Strict-Transport-Security`. If your site adds the same ones, hide one copy with `proxy_hide_header`.

## 6. Check
1. Log in as an admin with the second factor: the app list appears.
2. Log in as someone outside the admin group: refused.
3. Wait 10 minutes, tap Restart: Authelia asks for the password again and then for Accept. Authelia 4.39 does not repeat the second factor here; it is required when its own session starts. Keep that session short (`session: expiration` and `inactivity`) if you want the second factor more often.
4. Restart a harmless app and look at `journalctl -u tap-deploy-helper`: the action and the user are logged.

"Login refused" for an admin: `docker logs tap-deploy` gives the reason. `made without a second factor` means Authelia didn't report `mfa` in the login.

Someone you remove from the admin group stays logged in until their session ends, at most 8 hours. To end all sessions at once: `docker restart tap-deploy`.

## After a crash or power cut
If an update was cut off, the helper repairs it when it starts: it starts the new version and keeps it if it runs well, otherwise the old one comes back with its data from before the update. The data that this replaces is kept first, and the page names the folder. The page shows what it did. If that fails too, the app's page says so and "Go back" tries again.

## Updating tap-deploy itself
The web page can be listed as an app like any other (`workflow = "OWNER/tap-deploy/.github/workflows/release.yml"`, and `starting_version` for the first time). It disconnects for a moment while it replaces itself. The helper is only ever updated by hand, by repeating the first command of step 2 and `systemctl restart tap-deploy-helper`.
