# Deployment & Rollback Guide

## Local Development (Node.js 24)
```bash
npm install
npm test
npm start
```

## Docker Compose (Node.js 24)
```bash
docker compose up --build -d
```

## Rollback
Revert the container image tag in `docker-compose.yml` and verify `GET /health` returns `{"status":"ok","database":"connected"}`.
