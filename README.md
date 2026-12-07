# gjallarhorn

Gjallarhorn is a daemon that follows Certificate Transparency logs continuously,
keeps only the certificates with a name under a watched domain, and serves them
over an authenticated HTTP API.

```
 ┌──────────┐  PUT /v1/watch          ┌──────────────┐   GET /v1/certs    ┌────────┐
 │ Heimdall │ ──────────────────────▶ │  Gjallarhorn │ ◀───────────────── │ mcp-ct │
 └──────────┘  (pushes the watchlist) │              │   GET /v1/status   └────────┘
                                      │ tails CT logs│
                                      │ stores hits  │
                                      └──────┬───────┘
                         Static CT tiles     │      PostgreSQL
                     ◀───────────────────────┴──────────────▶
```

- **Heimdall** owns the list of domains to watch and pushes it (full resync or
  unit add/remove).
- **Gjallarhorn** reads the Chrome log list, tails every usable or qualified
  Static CT log whose temporal interval has not ended, from its current size,
  parses each entry, and stores the certificates whose DNS names equal, or are
  subdomains of, a watched FQDN. The temporal interval bounds the expiry date
  of the certificates a shard accepts, so shards whose interval starts in the
  future are tailed too: they already receive today's certificates.
- **mcp-ct** reads the API to answer questions about a domain's certificates.

A name matches a watched FQDN when it is equal to it or one of its subdomains;
`*.example.com` counts as `example.com`. Removing a domain from the watchlist
keeps the certificates already collected.

## Configuration

| Variable | Default | |
|---|---|---|
| `GJALLARHORN_PG_DSN` | — | Required. PostgreSQL DSN. Migrations run at startup. |
| `GJALLARHORN_TOKEN` | — | Required. Bearer token for every route except `/healthz`. |
| `GJALLARHORN_CONTACT` | — | Required. E-mail address or `https://` URL, sent to logs in the User-Agent. |
| `GJALLARHORN_HTTP_ADDR` | `:8080` | Listen address. |
| `GJALLARHORN_LOG_LIST_URL` | `https://www.gstatic.com/ct/log_list/v3/log_list.json` | Log list v3. |
| `GJALLARHORN_LOG_LIST_REFRESH` | `6h` | Log list refresh period (Go duration). |
| `GJALLARHORN_CONCURRENCY` | `4` | Concurrent requests per log. |
| `GJALLARHORN_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`, case-insensitive. The CT log client only logs warnings and errors, except at `debug`. |

Read by `docker compose` only:

| Variable | Default | |
|---|---|---|
| `GJALLARHORN_IMAGE_TAG` | `latest` | Tag of `ghcr.io/sebdraven/gjallarhorn` to run: `latest` or a release (`1.2.3`, `1.2`) for tagged releases, `edge` or `sha-<commit>` for main. |
| `GJALLARHORN_HOST_PORT` | `8080` | Host port bound on `127.0.0.1`, forwarded to the container's port 8080. |
| `POSTGRES_PASSWORD` | — | Required. Password of the bundled PostgreSQL; must match the DSN. |

`gjallarhorn -version` prints the version injected at build time with
`-ldflags "-X main.version=…"`.

## Running

```sh
cp .env.example .env   # fill in the token, contact and passwords
docker compose up -d
curl -s localhost:8080/healthz
```

The API is published on `127.0.0.1:${GJALLARHORN_HOST_PORT:-8080}` only. Logs
are JSON on stderr; each tailer logs a `tail progress` line at most once a
minute while it advances. Docker rotates each container's log at 50 MB and
keeps five files.

## API

Every route except `/healthz` requires `Authorization: Bearer $GJALLARHORN_TOKEN`.
FQDNs must be lowercase, contain at least one dot and carry no scheme, path,
port, wildcard or trailing dot; anything else gets a `400`.

| Route | |
|---|---|
| `GET /healthz` | Liveness, no authentication. |
| `GET /v1/watch` | Watched domains. |
| `PUT /v1/watch[?source=…]` | Replace the whole watchlist with the JSON array in the body. Returns `added`, `removed`, `total`. |
| `PUT /v1/watch/{fqdn}[?source=…]` | Add one domain (idempotent, returns `created`). |
| `DELETE /v1/watch/{fqdn}` | Remove one domain (idempotent, returns `removed`). |
| `GET /v1/certs?domain=…` | Certificates for a domain, newest `not_before` first. |
| `GET /v1/status` | Per-log progress, watchlist size, stored certificates. |

`/v1/certs` parameters:

- `domain` (required): the FQDN to look up.
- `include_subdomains` (default `false`): also return certificates for names under `domain`.
- `since` (RFC 3339): only certificates first stored at or after this time (`first_seen_at`).
- `limit` (default 500, max 5000): `truncated` is `true` when more results exist.

`watch` tells "nothing seen" apart from "not watched": `watched` is true when the
domain or one of its parents is on the watchlist, `fqdn` is that entry and
`since` when it was added.

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  'localhost:8080/v1/certs?domain=example.com&include_subdomains=true'
```

```json
{
  "domain": "example.com",
  "include_subdomains": true,
  "since": null,
  "watch": { "watched": true, "fqdn": "example.com", "since": "2026-12-01T09:00:00Z" },
  "count": 1,
  "truncated": false,
  "certs": [
    {
      "sha256": "3f1c0d6e9a4b7c2d8e5f1a0b3c6d9e2f5a8b1c4d7e0f3a6b9c2d5e8f1a4b7c0d",
      "serial": "4a1f0c9e2b7d3e8f5a6c1b0d9e2f7a3c",
      "issuer": "CN=E7,O=Let's Encrypt,C=US",
      "not_before": "2026-12-06T22:14:03Z",
      "not_after": "2027-03-06T22:14:02Z",
      "dns_names": ["*.example.com", "example.com"],
      "is_precert": true,
      "first_seen_at": "2026-12-06T23:14:09Z",
      "logs": [
        { "log_id": "TnWjJ1yaEMM4W2zU3z9S6x3w4I4bjWnAsfpksWKaOd8=", "leaf_index": 812734512, "log_timestamp": "2026-12-06T23:14:04Z" }
      ]
    }
  ]
}
```

`/v1/status` returns, for each log ever tailed, `log_id`, `url`, `next_index`,
`last_checkpoint_size`, `last_checkpoint_at`, `lag` (entries behind the last
checkpoint), `last_success_at`, `last_error`, `last_error_at` and
`consecutive_failures`, plus `watchlist_size` and `certs_stored`.

- `last_checkpoint_size` and `last_checkpoint_at` are updated each time a
  checkpoint is fetched, even if reading the entries then fails, so `lag` keeps
  growing on a log that is stuck.
- `consecutive_failures` counts the failed cycles since the last successful
  one. A log is failing when it is non-zero; `last_error` is then the current
  error. A successful cycle resets it to 0 and clears `last_error` and
  `last_error_at`.
- A 404 on a partial tile (a growing log may have replaced it with the full
  tile) is retried at once on a new checkpoint, up to three times, before it
  counts as a failure.

## Limits

- No history: a log seen for the first time is tailed from its current size.
  Certificates logged before that, or while a watched domain was not on the
  watchlist, are not collected.
- Only Static CT (tiled) logs are covered. RFC 6962 logs are not tailed yet.
- A precertificate and its final certificate are stored as two entries with
  different `sha256`.

## Development

```sh
go vet ./...
go test ./...
```

Unit tests need neither network nor database.
