# MikroTik Metric Collector

This collector polls the RouterOS firewall connection table via REST or the
native RouterOS API, adds
GeoIP and ASN data, and writes IPv4 connection snapshots to ClickHouse. Each
valid connection produces two rows per poll, one for the original direction
and one for the reply. Invalid connections are skipped and counted in the log.

## Run with Docker Compose

1. Enable the [selected RouterOS service](#routeros-connection) and give the
   collector account read access to the firewall connection table.
2. Copy the example configuration if you do not already have a local file.

   ```sh
   cp -n .env.example .env
   ```

3. Edit `.env`. Replace the example credentials and set `UA` to a user agent
   with your contact information for the BGP.tools feeds.
4. Choose how to provide the GeoLite2 City database.

   - **Automatic download** — Set both `MAXMIND_ACCOUNT_ID` and
     `MAXMIND_LICENSE_KEY` in `.env`. The first run downloads a missing
     database. Leave the file in place between runs.
   - **Manual installation** — Leave both values empty and place
     `GeoLite2-City.mmdb` in `./geoip/` before starting. If upgrading from
     the single-file Compose mount, move the file from the repository root
     into this directory.

   Compose mounts `./geoip` at `/data/geoip` with write access for atomic
   updates. The City database provides registered country, city, and coordinates.
5. Start the services and check the collector log.

   ```sh
   docker compose up -d --build
   docker compose logs -f app
   ```

The collector creates the configured database and table if needed. Collection
starts after the City database and ASN data load successfully. At startup and
every 24 hours, the collector checks MaxMind for updates when credentials are
configured, then opens the local database. A failed download can use an existing
valid file. Without a usable file, startup fails. ASN data comes from BGP.tools
on the same schedule. Each successful refresh clears the lookup cache.

## RouterOS connection

Select one transport in `.env`. Existing installations use REST by default.

| `MIKROTIK_API_MODE` | RouterOS service | Default port | Transport |
| --- | --- | --- | --- |
| `rest` | `www-ssl` | 443 | HTTPS |
| `api-ssl` | `api-ssl` | 8729 | Native API over TLS |
| `api` | `api` | 8728 | Plain TCP, including the password |

For a router with a trusted certificate, use its matching hostname or IP.

```dotenv
MIKROTIK_ROUTER_IP=router.example.com
MIKROTIK_API_MODE=api-ssl
MIKROTIK_API_PORT=8729
MIKROTIK_VERIFY_SSL=true
```

An unset or blank `MIKROTIK_VERIFY_SSL` enables verification for `api-ssl`
and preserves the previous REST default of disabled verification. If your
existing file contains `MIKROTIK_VERIFY_SSL=false`, change it to `true`
when switching to a trusted certificate. TLS failures never trigger a fallback
to plain TCP.

REST reads `/rest/ip/firewall/connection`. The [native API](https://manual.mikrotik.com/docs/developer-guides/api/)
uses the direct login supported since RouterOS 6.43 and requests the required
fields from `/ip/firewall/connection/print`. The collector reuses the authenticated
socket across polls. It discards incomplete replies and retries a lost connection
once. Both transports use the same ClickHouse schema.

## Configuration

Runtime environment variables take precedence over `.env`. Keep credentials
out of version control. The Docker build includes only the application source
and `requirements.txt`.

| Setting | Purpose |
| --- | --- |
| `MIKROTIK_ROUTER_IP` | Router address without a URL scheme or path |
| `MIKROTIK_API_MODE` | `rest` (default), `api-ssl`, or `api` |
| `MIKROTIK_API_PORT` | Optional port from 1 to 65535. Overrides a port in the router address. |
| `MIKROTIK_API_USER`, `MIKROTIK_API_PASSWORD` | RouterOS credentials for the selected service |
| `MIKROTIK_VERIFY_SSL` | Set to `true` to verify the router certificate for HTTPS or API-SSL. |
| `SCRAPE_INTERVAL` | Positive polling interval in seconds. The example uses 10. |
| `CLICKHOUSE_HOST`, `CLICKHOUSE_PORT` | Native ClickHouse endpoint. Compose uses `clickhouse:9000` inside the app container. |
| `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` | ClickHouse credentials |
| `CLICKHOUSE_DB`, `CLICKHOUSE_TABLE` | Target database and table. The example uses `mikrotik_traffic.mikrotik_connections`. |
| `GEOIP_DB_DIR` | Directory containing `GeoLite2-City.mmdb` for local runs |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | Optional numeric account ID and license key. Supplying only one prevents startup. |
| `UA` | User agent for ASN downloads |

Compose stores ClickHouse data in `./clickhouse_data` and publishes the native
port (9000 by default) and HTTP port 8123. Restrict access to trusted clients.

## Local development

From the repository root, create a Python 3.13 environment and install the
dependencies, including `roul>=0.3.0`.

```sh
uv venv --python 3.13
uv pip install -r requirements.txt
.venv/bin/python -m unittest discover
```

The unit tests use mocks and require no running router or database. To collect
live data, configure the router, a reachable ClickHouse server, and either a
local City database or MaxMind credentials. Then run `.venv/bin/python app.py`.

**Live verification** uses the configured router and ClickHouse server.
Run `.venv/bin/python verify_setup.py` with an account that can create and drop
databases. The verifier creates a unique temporary database, runs the collector
for 150 seconds, checks for inserted rows, and drops the database it created.
It exits with a nonzero status if verification or cleanup fails.

## Project layout

| Path | Responsibility |
| --- | --- |
| `app.py` | Entry point for Docker and local runs |
| `src/main.py` | Startup, scheduling, and shutdown |
| `src/config.py` | Environment loading and typed settings |
| `src/mikrotik/` | REST and native RouterOS clients |
| `src/collector.py` | Request retries and batch collection |
| `src/records.py` | Field validation and conversion to directional rows |
| `src/geoip.py` | GeoIP reader, ASN snapshots, locking, and lookup cache |
| `src/clickhouse.py` | Client creation, MergeTree schema, and batch inserts |
| `tests/` | Unit tests by responsibility |
| `verify_setup.py` | Live verification in an isolated database |

## Grafana dashboard queries

Select the configured database in your ClickHouse data source. Replace
`mikrotik_connections` if you changed the table name. The queries use Grafana's
`${__from}` and `${__to}` timestamps in milliseconds.

The [MergeTree schema](src/clickhouse.py) partitions rows by month.
`bytes` and `packets` are cumulative connection counters. Summing them across
polls counts the same traffic repeatedly. The ranking and map panels below
use the latest snapshot in the selected range. Rates use the values reported
by RouterOS. Coordinates are stored as integers scaled by 1,000.

### Traffic rate by poll (Time series)

```sql
SELECT current_time AS time, sum(rate) AS total_rate
FROM mikrotik_connections
WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
GROUP BY current_time
ORDER BY current_time
```

### Top source IPs (Bar gauge)

```sql
SELECT src_ip, sum(bytes) AS volume
FROM mikrotik_connections
WHERE current_time = (
    SELECT maxOrNull(current_time)
    FROM mikrotik_connections
    WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
)
GROUP BY src_ip
ORDER BY volume DESC
LIMIT 10
```

### Top destination IPs (Bar gauge)

```sql
SELECT dst_ip, sum(bytes) AS volume
FROM mikrotik_connections
WHERE current_time = (
    SELECT maxOrNull(current_time)
    FROM mikrotik_connections
    WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
)
GROUP BY dst_ip
ORDER BY volume DESC
LIMIT 10
```

### Protocol distribution (Pie chart)

```sql
SELECT protocol, sum(bytes) AS volume
FROM mikrotik_connections
WHERE current_time = (
    SELECT maxOrNull(current_time)
    FROM mikrotik_connections
    WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
)
GROUP BY protocol
ORDER BY volume DESC
```

### Source locations (Geomap)

```sql
SELECT src_latitude / 1000 AS lat, src_longitude / 1000 AS lon, sum(bytes) AS volume
FROM mikrotik_connections
WHERE current_time = (
    SELECT maxOrNull(current_time)
    FROM mikrotik_connections
    WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
)
  AND (src_latitude != 0 OR src_longitude != 0)
GROUP BY lat, lon
```

### Top source networks (Bar gauge)

```sql
SELECT if(src_asn_name = '', 'Unknown', src_asn_name) AS provider, sum(bytes) AS volume
FROM mikrotik_connections
WHERE current_time = (
    SELECT maxOrNull(current_time)
    FROM mikrotik_connections
    WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
)
GROUP BY provider
ORDER BY volume DESC
LIMIT 10
```

### Recent connection rows (Table)

```sql
SELECT current_time, src_ip, src_port, dst_ip, dst_port, protocol,
       src_country_name, formatReadableSize(bytes) AS size, tcp_state
FROM mikrotik_connections
WHERE current_time BETWEEN toDateTime(intDiv(${__from}, 1000)) AND toDateTime(intDiv(${__to}, 1000))
ORDER BY current_time DESC
LIMIT 100
```
