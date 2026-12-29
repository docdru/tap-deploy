FROM docker.io/library/docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=docker /usr/local/bin/docker /usr/bin/docker
COPY --from=docker /usr/local/libexec/docker/cli-plugins/docker-compose /usr/libexec/docker/cli-plugins/
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY tap_deploy_helper.py /usr/local/sbin/
# The helper refuses to restart or update a container with this label: itself.
LABEL tap-deploy.role=helper
CMD ["python3", "-I", "/usr/local/sbin/tap_deploy_helper.py", "/opt/tap-deploy/helper.toml"]
