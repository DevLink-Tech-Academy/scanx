# Hardened: an unprivileged runtime user.
FROM node:20-slim
RUN useradd -m app
USER app
CMD ["node", "server.js"]
