# Installing tap-deploy

Placeholders: `updates.example.org` (this page), `auth.example.org` (Authelia), `OWNER` (this repo's owner). Commands run as root on the server. Tested pieces: Python 3.11 or newer, Docker with Compose v2, nginx, Authelia 4.39.

## 1. cosign
```bash
cd /tmp
V=v3.1.7
curl -fLO https://github.com/sigstore/cosign/releases/download/$V/cosign-linux-amd64
curl -fLO https://github.com/sigstore/cosign/releases/download/$V/cosign_checksums.txt
grep ' cosign-linux-amd64$' cosign_checksums.txt | sha256sum -c && install -m 755 cosign-linux-amd64 /usr/local/bin/cosign
```
It must print `cosign-linux-amd64: OK`.

## 2. Helper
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
nano /opt/tap-deploy/compose.yml
cd /opt/tap-deploy && docker compose up -d
```

## 5. nginx
`/etc/nginx/sites-available/updates.example.org`:
```nginx
server {
    listen 80;
    server_name updates.example.org;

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
tap-deploy sends its own security headers. If your site adds the same ones, hide one copy with `proxy_hide_header`.

## 6. Check
1. Log in as an admin with the second factor: the app list appears.
2. Log in as someone outside the admin group: refused.
3. Wait 10 minutes, tap Restart: Authelia asks for the password again and then for Accept. Authelia 4.39 does not repeat the second factor here; it is required when its own session starts. Keep that session short (`session: expiration` and `inactivity`) if you want the second factor more often.
4. Restart a harmless app and look at `journalctl -u tap-deploy-helper`: the action and the user are logged.

"Login refused" for an admin: `docker logs tap-deploy` gives the reason. `made without a second factor` means Authelia didn't report `mfa` in the login.

## Updating tap-deploy itself
The web page can be listed as an app like any other (`workflow = "OWNER/tap-deploy/.github/workflows/release.yml"`). It disconnects for a moment while it replaces itself. The helper is only ever updated by hand, by repeating the first command of step 2 and `systemctl restart tap-deploy-helper`.
