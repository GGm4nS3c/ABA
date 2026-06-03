# syntax=docker/dockerfile:1.7

FROM node:22-bookworm-slim AS deps
WORKDIR /app/apps/scanner-web
COPY apps/scanner-web/package.json apps/scanner-web/package-lock.json ./
RUN npm ci

FROM node:22-bookworm-slim AS builder
ARG NEXT_PUBLIC_API_BASE_URL=http://localhost:8001
ARG NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=
ARG NEXT_PUBLIC_WSL_DISTRO_NAME=
ENV NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL}
ENV NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=${NEXT_PUBLIC_EDITOR_PATH_MAPPINGS}
ENV NEXT_PUBLIC_WSL_DISTRO_NAME=${NEXT_PUBLIC_WSL_DISTRO_NAME}
WORKDIR /app
COPY --from=deps /app/apps/scanner-web/node_modules apps/scanner-web/node_modules
COPY apps/scanner-web apps/scanner-web
WORKDIR /app/apps/scanner-web
RUN npm run build

FROM node:22-bookworm-slim AS web
ENV NODE_ENV=production \
    NEXT_PUBLIC_API_BASE_URL=http://localhost:8001 \
    NEXT_PUBLIC_EDITOR_PATH_MAPPINGS= \
    NEXT_PUBLIC_WSL_DISTRO_NAME= \
    INTERNAL_API_BASE_URL=http://api:8001 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
WORKDIR /app/apps/scanner-web
COPY --from=builder /app/apps/scanner-web ./
EXPOSE 3000
CMD ["npm", "run", "start"]
