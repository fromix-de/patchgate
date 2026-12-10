-- Squid writes an extra "NONE_NONE/200 CONNECT" line with a bump mode when it
-- ends a TLS step. Such lines are no longer counted in the statistics; remove
-- the ones that were already counted (as far as their log entries are still
-- stored).
CREATE TEMP TABLE tls_step AS
SELECT (ts_ms / 3600000) * 3600 AS hour, client_ip, host, result_code, method, denied,
       CASE WHEN bump_mode IN ('splice', 'peek') THEN 'splice' ELSE 'bump' END AS tls
FROM log_entries
WHERE method = 'CONNECT' AND http_status = 200 AND result_code LIKE 'NONE%'
  AND bump_mode IN ('bump', 'stare', 'server-first', 'client-first', 'splice', 'peek');

UPDATE stats_traffic SET requests = requests - (
    SELECT COUNT(*) FROM tls_step s
    WHERE s.hour = stats_traffic.hour AND s.client_ip = stats_traffic.client_ip
      AND s.host = stats_traffic.host AND s.denied = stats_traffic.denied)
WHERE EXISTS (
    SELECT 1 FROM tls_step s
    WHERE s.hour = stats_traffic.hour AND s.client_ip = stats_traffic.client_ip
      AND s.host = stats_traffic.host AND s.denied = stats_traffic.denied);

UPDATE stats_results SET requests = requests - (
    SELECT COUNT(*) FROM tls_step s
    WHERE s.hour = stats_results.hour AND s.result_code = stats_results.result_code
      AND s.method = stats_results.method AND s.denied = stats_results.denied AND s.tls = stats_results.tls)
WHERE EXISTS (
    SELECT 1 FROM tls_step s
    WHERE s.hour = stats_results.hour AND s.result_code = stats_results.result_code
      AND s.method = stats_results.method AND s.denied = stats_results.denied AND s.tls = stats_results.tls);

DELETE FROM stats_traffic WHERE requests <= 0;
DELETE FROM stats_results WHERE requests <= 0;
DROP TABLE tls_step;
