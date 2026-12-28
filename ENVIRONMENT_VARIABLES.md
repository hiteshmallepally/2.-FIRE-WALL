# Environment Variables Reference

| Variable | Component | Required in Production | Description |
|---|---|---|---|
| `NODE_ENV` | Node.js API | Yes (`production`) | Disables dev fallbacks; enforces `TCF_MASTER_KEY` |
| `PORT` | Node.js API | No (default `8080`) | HTTP listening port |
| `TCF_MASTER_KEY` | `SecretsManager` | Yes (`>= 32` chars) | Master key for AES-256-GCM envelope encryption |
| `TCF_CAPABILITY_SECRET` | `CapabilityManager` | Yes (`>= 32` chars) | HMAC-SHA256 signing key for short-lived capability tokens |
| `TCF_DB_PATH` | `FirewallDatabase` | No (dev SQLite) | Path to `tcf.db` in local dev |
| `DATABASE_URL` | Python / Production | Yes | PostgreSQL connection string (`postgresql+asyncpg://...`) |
| `REDIS_URL` | Python / Workers | Yes | Redis connection URL (`redis://...`) |
| `JWT_SECRET_KEY` | Python FastAPI | Yes | JWT signing/verification key for `JwtHandler` |
