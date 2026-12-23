# GuardianNode architecture

```mermaid
flowchart LR
    D[Synthetic flows] --> S
    P[Saved capture] --> C[Scapy flow counter]
    L[Opt-in passive input] --> C
    C --> S[Python sensor]
    S -->|JSON lines| E[Node.js rule engine]
    E -->|batch totals and alerts| B[(SQLite or MongoDB)]
    E --> A[Express API]
    A -->|WebSocket refresh| R[React console]
    R -->|REST reads and reviews| A
    A -->|review state| B
```

## Data contract

The server owns one sensor subprocess. No remotely reachable ingestion endpoint exists. Each newline-delimited JSON entry is a batch or a readiness marker. A batch carries a Unix timestamp in seconds, the number of packets that exceeded the flow limit, and a list of summaries.

```json
{"batch":{"ts":1797188700,"dropped":0,"flows":[{"src":"198.51.100.9","dst":"10.0.0.7","protocol":"TCP","port":443,"direction":"Inbound","packets":5,"bytes":1740}]}}
{"ready":true}
```

Scapy sums IP bytes and counts by outer source, destination, transport and destination port. It keeps at most 512 distinct keys per five-second batch. New keys beyond that limit contribute to the overflow metric. That metric excludes any losses upstream of the process. Only the outer IP header and its immediate protocol are classified. IPv6 extension headers and fragmented data may be categorized as Other. This is a flow summary, not a TCP session reconstruction.

The six rules in `backend/detect.js` score individual summaries or a single source and destination pair within a batch. They do not infer the success of a connection or inspect content. Routine administration, backups and resolver activity can generate matches. Calibration needs representative labeled data. The UI keeps the latest 500 flow records and up to 2,000 detections within the last hour. It explicitly flags the alert limit.

## HTTP and WebSocket

The service listens on IPv4 loopback and allows the local host and port only. Browser requests use the same origin. Helmet supplies response headers and the REST API allows 240 requests per minute per source. Local sign-in uses a one-time code printed in the server terminal. A successful exchange issues an eight-hour, HTTP-only, SameSite Strict cookie for a single local analyst and rotates the code. Mutations require an exact matching Origin. All data endpoints and WebSocket upgrades check the session. Sign-out and expiry close associated sockets and clear the interface. The standalone file preview only renders synthetic data and never calls the API. Keep it off shared networks and do not proxy it publicly.

| Method and path | Result |
| --- | --- |
| GET /ready | Public local launcher readiness marker |
| POST /api/login | Exchange the current terminal code for a local session |
| GET /api/session | Verify the local session and return role and expiry |
| POST /api/logout | Invalidate the session, close streams and expire the cookie |
| GET /api/health | Source mode, sensor state and storage backend |
| GET /api/snapshot | Session metadata, rules, bounded records and batch counters |
| GET /api/stats | Counts for total, critical, high and medium detections |
| GET /api/threat-feed | Alerts in descending batch order |
| GET /api/analytics | Thirty bins with severity counts |
| GET /api/ai-insights | Deterministic summaries tagged with source "rules" |
| GET /api/attack-map | Simulated source counts in demo mode, empty otherwise |
| PATCH /api/alerts/:id | Change the status to Open or Reviewed |
| WS /stream | A refresh notification triggers a new snapshot read |

The five reporting endpoints accept `?minutes=5`, `15`, `30` or `60` and default to 60. Each interval excludes its start and includes its end. The console and API share `shared/metrics.js`. The same review operation serves both the command panel and the alert dialog. A PATCH requires a JSON body such as `{"status":"Reviewed","revision":0,"reason":"Checked the approved maintenance window"}`. A stale revision or pending update returns 409. SQLite records status and the attributed review event in one transaction. MongoDB updates the status and appends the event in one document. SQLite sweeps events after 24 hours. MongoDB retains the event history until the review document expires, about 24 hours after its last write. Raw commands are kept out of storage. An unknown detection returns 404. An invalid status or reporting interval returns 400.

## Future work

The original flowchart's AI engine, external reputation services, accounts and outbound notifications are outside this build. Keep future model assessments separate from detection evidence. Use approved, anonymized data, measure false positives and missed events, and present recommendations for human review before considering any automated actions.
