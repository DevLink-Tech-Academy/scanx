# Hardened: root only while installing, then an unprivileged user.
FROM debian:12-slim
USER root
RUN apt-get update && apt-get install -y curl
USER app
CMD ["app"]
