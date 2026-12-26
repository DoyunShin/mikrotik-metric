-- Run after src/schema.sql in an empty ClickHouse Local database.
INSERT INTO connections VALUES
('00000000-0000-0000-0000-000000000001', '*1', '10.0.0.1', 1234, '1.1.1.1', 443,
 '1.1.1.1', 443, '8.8.8.8', 4567, 'tcp', 0);
INSERT INTO ip_metadata VALUES
('10.0.0.1', '2026-01-01 00:00:00.100000', 1, 'A', 'KR', 'Korea', 'Seoul', 100, 200),
('10.0.0.1', '2026-01-01 00:00:00.200000', 2, 'B', 'US', 'USA', 'Miami', 300, 400),
('1.1.1.1', '2026-01-01 00:00:00.100000', 3, 'C', 'AU', 'Australia', 'Sydney', 500, 600),
('8.8.8.8', '2026-01-01 00:00:00.100000', 4, 'D', 'US', 'USA', 'Boston', 700, 800);
INSERT INTO connection_metrics VALUES
('2026-01-01 00:00:00.100000', '00000000-0000-0000-0000-000000000001', 10, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 'established', 20),
('2026-01-01 00:00:00.200000', '00000000-0000-0000-0000-000000000001', 10, 18446744073709551615, 3, 3, 5, 6, 6, 7, 8, 9, 10, 'established', 19),
('2026-01-01 00:00:30.200000', '00000000-0000-0000-0000-000000000001', 10, 12, 6, 3, 1, 7, 6, 7, 8, 9, 10, 'established', 18);

-- Replay a batch before background merges.
INSERT INTO connection_metrics SELECT * FROM connection_metrics;
INSERT INTO connections SELECT * FROM connections;
INSERT INTO ip_metadata SELECT * FROM ip_metadata;

SELECT throwIf(count() != 6 OR countIf(src_city = 'Seoul') != 1 OR countIf(src_city = 'Miami') != 2
               OR countIf(dst_city = 'Boston' AND dst_port = 4567 AND src_port = 443 AND bytes = 6) != 3)
FROM v_mikrotik_connections;
SELECT throwIf(count() != 3 OR countIf(city = 'Miami') != 1) FROM v_ip_metadata_latest;
SELECT throwIf(count() != 6 OR sum(is_first) != 2 OR sum(is_reset) != 1 OR sum(is_gap) != 2
               OR countIf(is_first AND bytes_delta != 0) != 0
               OR countIf(bytes_delta = 18446744073709551615 AND interval_us = 100000) != 1)
FROM v_flow_deltas;
SELECT throwIf(count() != 1 OR any(bytes_delta) != 12 OR any(packets_delta) != 3
               OR any(fasttrack_bytes_delta) != 1 OR any(fasttrack_packets_delta) != 1
               OR any(avg_bps) != 3.2 OR any(src_asn) != 2)
FROM v_flow_deltas_enriched
WHERE current_time >= '2026-01-01 00:00:30' AND direction = 'orig';

-- Verify all compatibility columns in legacy order, including actual NAT endpoints.
SELECT throwIf(count() != 2) FROM (
    SELECT * FROM v_mikrotik_connections WHERE current_time = '2026-01-01 00:00:30'
    INTERSECT
    SELECT toDateTime('2026-01-01 00:00:30'),
           toUUID('00000000-0000-0000-0000-000000000001'),
           toIPv4(src), sport, toIPv4(dst), dport, 'tcp', b, p, r, fb, fp, 'established', 18,
           sa, sn, sc, scn, sci, slat, slon, da, dn, dc, dcn, dci, dlat, dlon, 0
    FROM values(
        'src String, sport UInt16, dst String, dport UInt16, b UInt64, p UInt64, r UInt64, fb UInt64, fp UInt64,
         sa UInt32, sn String, sc FixedString(2), scn String, sci String, slat Int32, slon Int32,
         da UInt32, dn String, dc FixedString(2), dcn String, dci String, dlat Int32, dlon Int32',
        ('10.0.0.1', 1234, '1.1.1.1', 443, 12, 6, 3, 1, 7,
         2, 'B', 'US', 'USA', 'Miami', 300, 400, 3, 'C', 'AU', 'Australia', 'Sydney', 500, 600),
        ('1.1.1.1', 443, '8.8.8.8', 4567, 6, 7, 8, 9, 10,
         3, 'C', 'AU', 'Australia', 'Sydney', 500, 600, 4, 'D', 'US', 'USA', 'Boston', 700, 800)
    )
);
