CREATE TABLE IF NOT EXISTS connections (
    connection_id UUID CODEC(ZSTD(1)),
    routeros_id String CODEC(ZSTD(1)),
    src_ip IPv4 CODEC(ZSTD(1)),
    src_port UInt16 CODEC(ZSTD(1)),
    dst_ip IPv4 CODEC(ZSTD(1)),
    dst_port UInt16 CODEC(ZSTD(1)),
    reply_src_ip IPv4 CODEC(ZSTD(1)),
    reply_src_port UInt16 CODEC(ZSTD(1)),
    reply_dst_ip IPv4 CODEC(ZSTD(1)),
    reply_dst_port UInt16 CODEC(ZSTD(1)),
    protocol LowCardinality(String) CODEC(ZSTD(1)),
    is_private UInt8 CODEC(ZSTD(1))
)
ENGINE = ReplacingMergeTree
ORDER BY connection_id;

CREATE TABLE IF NOT EXISTS connection_metrics (
    current_time DateTime64(6) CODEC(ZSTD(1)),
    connection_id UUID CODEC(ZSTD(1)),
    scrape_interval UInt32 CODEC(ZSTD(1)),
    orig_bytes UInt64 CODEC(ZSTD(1)),
    orig_packets UInt64 CODEC(ZSTD(1)),
    orig_rate UInt64 CODEC(ZSTD(1)),
    orig_fasttrack_bytes UInt64 CODEC(ZSTD(1)),
    orig_fasttrack_packets UInt64 CODEC(ZSTD(1)),
    repl_bytes UInt64 CODEC(ZSTD(1)),
    repl_packets UInt64 CODEC(ZSTD(1)),
    repl_rate UInt64 CODEC(ZSTD(1)),
    repl_fasttrack_bytes UInt64 CODEC(ZSTD(1)),
    repl_fasttrack_packets UInt64 CODEC(ZSTD(1)),
    tcp_state LowCardinality(String) CODEC(ZSTD(1)),
    timeout UInt32 CODEC(Delta, ZSTD(1))
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(current_time)
ORDER BY (toStartOfHour(current_time), connection_id, current_time);

CREATE TABLE IF NOT EXISTS ip_metadata (
    ip IPv4 CODEC(ZSTD(1)),
    observed_at DateTime64(6) CODEC(ZSTD(1)),
    asn UInt32 CODEC(ZSTD(1)),
    asn_name LowCardinality(String) CODEC(ZSTD(1)),
    country LowCardinality(FixedString(2)) CODEC(ZSTD(1)),
    country_name LowCardinality(String) CODEC(ZSTD(1)),
    city LowCardinality(String) CODEC(ZSTD(1)),
    latitude Int32 CODEC(ZSTD(1)),
    longitude Int32 CODEC(ZSTD(1))
)
ENGINE = ReplacingMergeTree
ORDER BY (ip, observed_at);

CREATE VIEW IF NOT EXISTS v_ip_metadata_latest AS
SELECT *
FROM ip_metadata
ORDER BY ip, observed_at DESC
LIMIT 1 BY ip;

CREATE VIEW IF NOT EXISTS v_connections AS
SELECT m.*, c.* EXCEPT (connection_id)
FROM connection_metrics AS m FINAL
LEFT ANY JOIN connections AS c USING (connection_id);

CREATE VIEW IF NOT EXISTS v_flows AS
SELECT current_time, connection_id, routeros_id, scrape_interval,
       CAST(side AS Enum8('orig' = 1, 'repl' = 2)) AS direction,
       if(side = 1, src_ip, reply_src_ip) AS src_ip,
       if(side = 1, src_port, reply_src_port) AS src_port,
       if(side = 1, dst_ip, reply_dst_ip) AS dst_ip,
       if(side = 1, dst_port, reply_dst_port) AS dst_port,
       protocol,
       if(side = 1, orig_bytes, repl_bytes) AS bytes,
       if(side = 1, orig_packets, repl_packets) AS packets,
       if(side = 1, orig_rate, repl_rate) AS rate,
       if(side = 1, orig_fasttrack_bytes, repl_fasttrack_bytes) AS fasttrack_bytes,
       if(side = 1, orig_fasttrack_packets, repl_fasttrack_packets) AS fasttrack_packets,
       tcp_state, timeout, is_private
FROM v_connections
ARRAY JOIN [1, 2] AS side;

CREATE VIEW IF NOT EXISTS v_flow_deltas AS
SELECT * EXCEPT (prev_time, prev_bytes, prev_packets, prev_ft_bytes, prev_ft_packets),
       toUInt64(toInt128(bytes) - if(bytes < prev_bytes, 0, prev_bytes)) AS bytes_delta,
       toUInt64(toInt128(packets) - if(packets < prev_packets, 0, prev_packets)) AS packets_delta,
       toUInt64(toInt128(fasttrack_bytes) - if(fasttrack_bytes < prev_ft_bytes, 0, prev_ft_bytes)) AS fasttrack_bytes_delta,
       toUInt64(toInt128(fasttrack_packets) - if(fasttrack_packets < prev_ft_packets, 0, prev_ft_packets)) AS fasttrack_packets_delta,
       toUInt64(toUnixTimestamp64Micro(current_time) - toUnixTimestamp64Micro(prev_time)) AS interval_us,
       if(interval_us = 0, 0., bytes_delta * 8000000. / interval_us) AS avg_bps,
       if(interval_us = 0, 0., packets_delta * 1000000. / interval_us) AS avg_pps,
       interval_us = 0 AS is_first,
       bytes < prev_bytes OR packets < prev_packets OR fasttrack_bytes < prev_ft_bytes OR fasttrack_packets < prev_ft_packets AS is_reset,
       interval_us > scrape_interval * 1500000 AS is_gap
FROM (
    SELECT *,
           lagInFrame(current_time, 1, current_time) OVER w AS prev_time,
           lagInFrame(bytes, 1, bytes) OVER w AS prev_bytes,
           lagInFrame(packets, 1, packets) OVER w AS prev_packets,
           lagInFrame(fasttrack_bytes, 1, fasttrack_bytes) OVER w AS prev_ft_bytes,
           lagInFrame(fasttrack_packets, 1, fasttrack_packets) OVER w AS prev_ft_packets
    FROM v_flows
    WINDOW w AS (PARTITION BY connection_id, direction ORDER BY current_time ROWS BETWEEN 1 PRECEDING AND CURRENT ROW)
);

CREATE VIEW IF NOT EXISTS v_flows_enriched AS
SELECT f.*,
       s.asn AS src_asn, s.asn_name AS src_asn_name, s.country AS src_country,
       s.country_name AS src_country_name, s.city AS src_city,
       s.latitude AS src_latitude, s.longitude AS src_longitude,
       d.asn AS dst_asn, d.asn_name AS dst_asn_name, d.country AS dst_country,
       d.country_name AS dst_country_name, d.city AS dst_city,
       d.latitude AS dst_latitude, d.longitude AS dst_longitude
FROM v_flows AS f
ASOF LEFT JOIN ip_metadata AS s FINAL ON f.src_ip = s.ip AND f.current_time >= s.observed_at
ASOF LEFT JOIN ip_metadata AS d FINAL ON f.dst_ip = d.ip AND f.current_time >= d.observed_at;

CREATE VIEW IF NOT EXISTS v_flow_deltas_enriched AS
SELECT f.*,
       s.asn AS src_asn, s.asn_name AS src_asn_name, s.country AS src_country,
       s.country_name AS src_country_name, s.city AS src_city,
       s.latitude AS src_latitude, s.longitude AS src_longitude,
       d.asn AS dst_asn, d.asn_name AS dst_asn_name, d.country AS dst_country,
       d.country_name AS dst_country_name, d.city AS dst_city,
       d.latitude AS dst_latitude, d.longitude AS dst_longitude
FROM v_flow_deltas AS f
ASOF LEFT JOIN ip_metadata AS s FINAL ON f.src_ip = s.ip AND f.current_time >= s.observed_at
ASOF LEFT JOIN ip_metadata AS d FINAL ON f.dst_ip = d.ip AND f.current_time >= d.observed_at;

CREATE VIEW IF NOT EXISTS v_mikrotik_connections AS
SELECT toDateTime(current_time) AS current_time, connection_id,
       src_ip, src_port, dst_ip, dst_port, protocol, bytes, packets, rate,
       fasttrack_bytes, fasttrack_packets, tcp_state, timeout,
       src_asn, src_asn_name, src_country, src_country_name,
       CAST(src_city AS String) AS src_city, src_latitude, src_longitude,
       dst_asn, dst_asn_name, dst_country, dst_country_name,
       CAST(dst_city AS String) AS dst_city, dst_latitude, dst_longitude, is_private
FROM v_flows_enriched;
