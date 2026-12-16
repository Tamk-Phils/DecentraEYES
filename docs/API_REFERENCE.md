# DecentraEYES REST API Reference (`/api/v1/`)

Interactive OpenAPI/Swagger documentation is served at `/docs` when the backend is running.

## Resource Groups

- **Authentication (`/api/v1/auth`)**: `POST /login`, `GET /me`, `GET /users` (admin), `POST /users` (admin).
- **Devices (`/api/v1/devices`)**: `GET /devices`, `GET /devices/{device_id}` (host metadata, agent status, recent events, linked alerts).
- **Agents (`/api/v1/agents`)**: `POST /register` (admin JWT or `X-Enrollment-Token`), `GET /agents`, `POST /{agent_id}/revoke` (admin).
- **Events (`/api/v1/events`)**: `POST /ingest` (accepts `SignedEventEnvelope` and Section 8 `CanonicalSpecEvent`), `POST /batch`, `GET /events`.
- **Network (`/api/v1/network`)**: `GET /network/summary` (bytes, packets, top talkers, protocol distribution).
- **Wireless (`/api/v1/wireless`)**: `GET/POST/DELETE /approved-aps`, `GET /wireless/events`.
- **Detection (`/api/v1/detection`)**: `GET /rules`, `POST /rules/{rule_id}/toggle`, `PATCH /rules/{rule_id}`.
- **Machine Learning (`/api/v1/ml`)**: `GET /status`, `GET /predictions`, `GET /evaluations`, `POST /retrain` (admin).
- **Alerts (`/api/v1/alerts`)**: `GET /alerts`, `PATCH /{alert_id}` (analyst+), `POST /{alert_id}/escalate` (analyst+).
- **Incidents (`/api/v1/incidents`)**: `GET /incidents`, `PATCH /{incident_id}`, `GET/POST /{incident_id}/notes`.
- **Integrity (`/api/v1/integrity`)**: `GET /summary` (verified count, rejected forged events, FIM events).
- **Reports (`/api/v1/reports`)**: `GET /forensics` (signed JSON bundle), `POST /export` (PDF/CSV across 8 domains), `GET /history`, `GET /download/{report_id}`.
- **Commands (`/api/v1/commands`)**: `GET /commands`, `POST /commands` (admin + `confirm_scoped_action=true`).
- **Settings & Audit (`/api/v1/settings`, `/api/v1/overview`, `/api/v1/audit-logs`)**.
