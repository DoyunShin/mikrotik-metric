#!/bin/sh
# Compare identical merged parts in an isolated ClickHouse instance.
set -eu
cd "$(dirname "$0")"
case "${1:-rolling}" in
    rolling) identity='number % 8893 + intDiv(number, 8893) * 1693' ;;
    persistent) identity='if(number % 8893 < 7200, number % 8893, number + 7200)' ;;
    *) echo "Usage: $0 [rolling|persistent]" >&2; exit 1 ;;
esac
{
    sed -n '/^CREATE TABLE IF NOT EXISTS connection_metrics /,/;$/p' src/schema.sql |
        sed -E 's/connection_metrics/plain/; s/(Double)?Delta, //g'
    cat <<'SQL'
CREATE TABLE timeout_only AS plain;
ALTER TABLE timeout_only MODIFY COLUMN timeout CODEC(Delta, ZSTD(1));
CREATE TABLE counters AS timeout_only;
ALTER TABLE counters
    MODIFY COLUMN orig_bytes CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN orig_packets CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN orig_fasttrack_bytes CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN orig_fasttrack_packets CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN repl_bytes CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN repl_packets CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN repl_fasttrack_bytes CODEC(Delta, ZSTD(1)),
    MODIFY COLUMN repl_fasttrack_packets CODEC(Delta, ZSTD(1));
CREATE TABLE delta AS counters;
ALTER TABLE delta MODIFY COLUMN current_time CODEC(DoubleDelta, ZSTD(1));
SQL
    echo "INSERT INTO plain WITH $identity AS id,"
    cat <<'SQL'
-- 60 ten-second polls, 8893 active connections, 1693 replacements per poll.
     intDiv(number, 8893) AS tick,
     cityHash64(id) AS seed,
     intDiv(tick * 943 + seed % 10000, 10000) AS step,
     intDiv(tick * 943 + cityHash64(seed) % 10000, 10000) AS back_step,
     seed % 100000 + 20 + step * (seed % 500 + 1) AS p,
     cityHash64(seed) % 100000 + 20 + back_step * (seed % 700 + 1) AS q,
     p * (seed % 1400 + 60) AS b,
     q * (cityHash64(seed) % 1400 + 60) AS r
SELECT toDateTime64('2026-12-01 12:00:00', 6) + toIntervalMicrosecond(tick * 10000000 + cityHash64(tick) % 50000),
       reinterpretAsUUID(MD5(toString(id))),
       10, b, p, if(cityHash64(number) % 10 = 0, seed % 1000000, 0),
       b - 120, p - 2, r, q, if(cityHash64(number + 3) % 10 = 0, seed % 500000, 0),
       r - 120, q - 2, if(seed % 4 = 0, 'none', 'established'), 86000 - tick * 10 - seed % 600
FROM numbers(533580);

INSERT INTO counters SELECT * FROM plain;
INSERT INTO timeout_only SELECT * FROM plain;
INSERT INTO delta SELECT * FROM plain;
OPTIMIZE TABLE plain FINAL;
OPTIMIZE TABLE counters FINAL;
OPTIMIZE TABLE timeout_only FINAL;
OPTIMIZE TABLE delta FINAL;
SELECT table, sum(rows) AS samples, sum(bytes_on_disk) AS disk_bytes,
       round(disk_bytes / samples, 2) AS bytes_per_sample
FROM system.parts WHERE active AND database = currentDatabase()
GROUP BY table ORDER BY table FORMAT PrettyCompact;
SELECT column, sumIf(column_data_compressed_bytes, table = 'plain') AS plain_bytes,
       sumIf(column_data_compressed_bytes, table = 'delta') AS delta_bytes
FROM system.parts_columns WHERE active AND database = currentDatabase()
GROUP BY column ORDER BY column FORMAT PrettyCompact;
SQL
} | docker run --rm --network none -i --entrypoint clickhouse clickhouse/clickhouse-server:26.3 \
    local --multiquery --path /tmp/benchmark --max_threads 4
