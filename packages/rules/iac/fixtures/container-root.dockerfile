FROM node:20 AS build
USER node
RUN npm ci
FROM node:20-slim # expect-finding: iac.container-root
COPY --from=build /app /app
CMD ["node", "/app/server.js"]
