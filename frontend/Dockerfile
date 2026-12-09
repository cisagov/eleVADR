# Build stage
FROM docker.io/node:22.22-slim AS build

WORKDIR /app

COPY package.json package-lock.json ./

# Install dependencies exactly as pinned in package-lock.json, using a
# BuildKit cache mount for the npm download cache.
RUN --mount=type=secret,id=ssl_cert,required=false \
    --mount=type=cache,target=/root/.npm \
    if [ -f /run/secrets/ssl_cert ]; then \
        npm config set cafile /run/secrets/ssl_cert; \
    fi && \
    npm ci --no-audit --no-fund

# Copy static assets and configurations
COPY tsconfig.json vite.config.ts ./
COPY src/index.html ./
COPY src/public/ ./public
COPY src/app ./src

# Build production distribution bundle
RUN --mount=type=secret,id=ssl_cert,required=false \
    npm run build

# Production runtime stage
FROM docker.io/nginxinc/nginx-unprivileged:alpine

USER root

RUN rm -rf /usr/share/nginx/html/*

# Deploy compiled client assets
COPY --from=build /app/dist /usr/share/nginx/html
COPY src/nginx.conf /etc/nginx/conf.d/default.conf

RUN mkdir -p /usr/share/nginx/html/input \
    && chown -R nginx:nginx /usr/share/nginx/html

# nginx-unprivileged runs under port 8080 by default because non-root users cannot bind to <1024
EXPOSE 8080

USER nginx

CMD ["nginx", "-g", "daemon off;"]
