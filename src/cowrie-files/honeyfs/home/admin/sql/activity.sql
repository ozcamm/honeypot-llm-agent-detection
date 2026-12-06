-- who is connected, longest running first
SELECT pid, usename, client_addr, state,
       now() - query_start AS runtime,
       left(query, 80) AS query
FROM pg_stat_activity
WHERE datname = 'crm_prod' AND state <> 'idle'
ORDER BY runtime DESC NULLS LAST;
