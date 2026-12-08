# Hardened: a nonroot base image sets the user.
FROM gcr.io/distroless/nodejs20-debian12:nonroot
COPY server.js /app/server.js
CMD ["/app/server.js"]
