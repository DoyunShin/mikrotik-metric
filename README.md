# MikroTik Metric Collector

This collector polls the RouterOS firewall connection table over HTTPS, adds
GeoIP and ASN data, and writes IPv4 connection snapshots to ClickHouse. Each
valid connection produces two rows per poll, one for the original direction
and one for the reply. Invalid connections are skipped and counted in the log.

## Run with Docker Compose

1. Enable the RouterOS REST API and give the collector account read access to
   `/rest/ip/firewall/connection`.
2. Copy the example configuration if you do not already have a local file.

   ```sh
   cp -n .env.example .env
   ```

3. Edit `.env`. Replace the example credentials and set `UA` to a user agent
   with your contact information for the BGP.tools feeds.
4. Place `GeoLite2-Country.mmdb` and `GeoLite2-City.mmdb` in the repository
   root. Compose mounts both files read-only under `/app`.
5. Start the services and check the collector log.

   ```sh
   docker compose up -d --build
   docker compose logs -f app
   ```

The collector creates the configured database and table if needed. Collection
starts after both GeoIP files and the ASN data load successfully. Every 24 hours
the collector reopens the local files and downloads fresh ASN data. Each
successful refresh clears the lookup cache. A failed refresh keeps the previous
data for that source.

## Configuration

Runtime environment variables take precedence over `.env`. Keep credentials
out of version control. The Docker build includes only the application source
and `requirements.txt`.

| Setting | Purpose |
| --- | --- |
| `MIKROTIK_ROUTER_IP` | Router address without a URL scheme or path |
| `MIKROTIK_API_USER`, `MIKROTIK_API_PASSWORD` | RouterOS REST credentials |
| `MIKROTIK_VERIFY_SSL` | Set to `true` to verify the router certificate. The example disables verification. |
| `SCRAPE_INTERVAL` | Positive polling interval in seconds. The example uses 10. |
| `CLICKHOUSE_HOST`, `CLICKHOUSE_PORT` | Native ClickHouse endpoint. Compose uses `clickhouse:9000` inside the app container. |
| `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` | ClickHouse credentials |
| `CLICKHOUSE_DB`, `CLICKHOUSE_TABLE` | Target database and table. The example uses `mikrotik_traffic.mikrotik_connections`. |
| `GEOIP_DB_DIR` | Directory containing both GeoLite2 files for local runs |
| `UA` | User agent for ASN downloads |

Compose stores ClickHouse data in `./clickhouse_data` and publishes the native
port (9000 by default) and HTTP port 8123. Restrict access to trusted clients.

## Local development

From the repository root, create a Python 3.13 environment and install the
dependencies, including `roul>=0.2.0`.

```sh
uv venv --python 3.13
uv pip install -r requirements.txt
.venv/bin/python -m unittest discover
```

The unit tests use mocks and require no running router or database. To collect
live data, configure the router, local GeoIP files, and a reachable ClickHouse
server, then run `.venv/bin/python app.py`.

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
| `src/collector.py` | RouterOS requests, retries, and batch collection |
| `src/records.py` | Field validation and conversion to directional rows |
| `src/geoip.py` | GeoIP readers, ASN snapshots, locking, and lookup cache |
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
