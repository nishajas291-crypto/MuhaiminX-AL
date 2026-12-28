# MuhaiminX Cloud Deployment Architecture (Part 6)

```mermaid
flowchart LR
  User["Web Dashboard & CFO Mobile PWA"] --> CDN["CDN Edge (UI Assets)"]
  User --> LB["Load Balancer (TLS 1.3)"]
  LB --> GW["API Gateway (Nginx / Rate Limit / Auth)"]
  GW --> API["Backend API Container (FastAPI)"]
  API --> AI["MuhaiminX AI Container (Isolated Zero-Trust)"]
  API --> DB1["PostgreSQL HA Primary (Encrypted)"]
  DB1 --> DB2["PostgreSQL Standby Replica (Sync/WAL)"]
  API --> PROM["Prometheus Metrics & Alertmanager"]
  AI --> PROM
  PROM --> GRAF["Grafana Security Dashboards"]
```

## Components

| Component | Artifact | Responsibility |
|---|---|---|
| Load Balancer & API Gateway | `deploy/nginx/gateway.conf` | TLS termination, rate limiting, SSE streaming proxy, security headers, `/static` & `/mobile` CDN cache rules |
| CDN for UI Assets | `deploy/nginx/gateway.conf` + `web/` + `mobile/` | Immutable long-cache static delivery for Web Dashboard & Mobile CFO PWA |
| MuhaiminX AI Container | `deploy/Dockerfile.agent` | Isolated non-root runtime executing **CryptaSentinel** & **MuhayminLock** |
| Backend API Container | `deploy/Dockerfile.api` | FastAPI layer handling uploads, RBAC/MFA, CFO approvals, SSE notifications, hash-chain writes |
| Database Cluster (HA) | `deploy/postgres_schema.sql` + `deploy/docker-compose.yml` | Primary + Replica PostgreSQL with immutability triggers (`BEFORE UPDATE/DELETE`) |
| Monitoring | `deploy/monitoring/prometheus.yml` + `alerts.yml` | Scrapes `/metrics`; alerts immediately on `chain_intact == 0` or `WIPED_0x000000` |
| Kubernetes Zero-Trust | `deploy/k8s/network-policies.yaml` + `deployments.yaml` | Default deny-all NetworkPolicy, least-privilege egress, HPA autoscaling, non-root containers |

## Security Controls

1. **Zero-Trust Network** — Kubernetes `default-deny-all` `NetworkPolicy` isolates `muhaiminx-agent` (reachable only from `backend-api`) and `postgres-ha` (reachable only from `backend-api` & replication).
2. **Encrypted Storage** — PostgreSQL volumes encrypted at rest (AES-256 KMS / LUKS), TLS 1.3 in transit, `scrypt` password hashing, HMAC-SHA256 invoice & CFO digital signatures.
3. **Role-Based Access Control (RBAC)** — Distinct least-privilege roles (`CFO`, `Finance`, `Compliance`, `Admin`) enforced on API endpoints with MFA step-up authentication.
4. **Immutable Audit Logging** — `BEFORE UPDATE` and `BEFORE DELETE` database triggers reject mutations on `ANOMALY_LOGS`, `APPROVALS`, `RECEIPTS`, and `TAMPER_EVENTS`.
5. **Hash-Chain Integrity & Wipe Marker** — Every audit row links `prev_hash → entry_hash` via SHA-256. Any tampering or missing sequence automatically logs `WIPED_0x000000` and fires a critical Prometheus alert.
