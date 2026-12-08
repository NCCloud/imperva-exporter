# imperva-exporter

```
usage: imperva_exporter.py [-h] [-w] [-i N] [-o N] [-t N] [-v]
                           [--prom-port PORT] [--prom-init-hours N]
                           [--traffic-metrics] [--policy-refresh N]
                           [--slack-room room-name]
                           [--slack-team <!subteam^ID|@team>]
                           prefix [prefix ...]

Check DDoS events on prefixes protected by Imperva

positional arguments:
  prefix                ip prefix(es), separated by space

optional arguments:
  -h, --help            show this help message and exit
  -w, --watch           keep running and and collect events continuously
  -i N, --interval N    check last N seconds, default: 300
  -o N, --overlap N     compensate latency and event reporting delays, default: 300 sec (watch mode only)
  -t N, --threshold N   report after N fails, default: 100 (watch mode only)
  -v, --debug           enable debug output

Prometheus metrics (watch mode only, needs prometheus_client module):
  --prom-port PORT      export Prometheus metrics on this port
  --prom-init-hours N   preload N hours of historical context, default: 24
  --traffic-metrics     export passed/blocked traffic and security policy
                        thresholds per traffic type
  --policy-refresh N    refresh security policy thresholds every N seconds,
                        default: 3600

Slack notifications (watch mode only):
  --slack-room room-name
                        send event notifications to this Slack channel,
                        SLACK_BOT_TOKEN env must be set
  --slack-team <!subteam^ID|@team>
                        mention this team in the Slack notification

required env vars: IMPERVA_API_ID, IMPERVA_API_KEY, IMPERVA_ACC_ID
```

## Exported Prometheus metrics

| Metric Name                    | Description                            |
| ------------------------------ | -------------------------------------- |
| `imperva_prefix_ddos_status`   | 0 or 1 when the prefix is under attack |
| `imperva_prefix_ddos_total`    | Recorded attacks on the prefix (count) |
| `imperva_api_failure_duration` | Current failure duration in seconds    |
| `imperva_api_errors_total`     | Recorded API/network errors  (count)   |

With `--traffic-metrics`:

| Metric Name                    | Labels                              | Description                                               |
| ------------------------------ | ----------------------------------- | --------------------------------------------------------- |
| `imperva_prefix_traffic_pps`   | `prefix`, `traffic`, `traffic_type` | Peak packets per second over the last poll window         |
| `imperva_prefix_traffic_bps`   | `prefix`, `traffic`, `traffic_type` | Peak bits per second over the last poll window            |
| `imperva_traffic_last_success_timestamp_seconds` | `prefix`          | Unix time of the last successful traffic update (0 until then) |
| `imperva_prefix_threshold_pps` | `prefix`, `scope`, `traffic_type`   | Security policy mitigation threshold, packets per second  |
| `imperva_prefix_threshold_bps` | `prefix`, `scope`, `traffic_type`   | Security policy mitigation threshold, bits per second     |

`traffic` is `passed` or `blocked`, `scope` is `range` or `single_ip`, `traffic_type` uses the
security policy names (`TOTAL`, `UDP`, `TCP`, `SYN`, ...). Types overlap (e.g. `SYN` is part of
`TCP`), so don't sum them, use `TOTAL`. Policy thresholds set to `*` (none) are exported as `+Inf`.

Traffic values are peaks over the poll window (`--interval` + `--overlap`, must be under 24h):
Imperva reports the newest ~2-3 minutes as zeros until it catches up, so the latest point is
not usable. Each poll makes 4 stats requests per prefix, thresholds are refreshed every
`--policy-refresh` seconds.

Traffic failures are tracked per prefix, separately from the events API (they count towards
`imperva_api_errors_total` only, not `imperva_api_failure_duration` or the Slack error report).
If any request for a prefix fails, its traffic series keep their previous values and
`imperva_traffic_last_success_timestamp_seconds` stops advancing. After recovery the window
reaches back to the last success (capped under 24h), so traffic dropped during the outage
still shows up once.

Example alerts:

```promql
# traffic is being dropped outside of a DDoS attack
imperva_prefix_traffic_pps{traffic="blocked", traffic_type="TOTAL"} > 0
  unless on(prefix) imperva_prefix_ddos_status == 1

# traffic metrics are stale (no successful update in 15 minutes)
time() - imperva_traffic_last_success_timestamp_seconds > 900

# legitimate traffic is above 80% of the range threshold
imperva_prefix_traffic_pps{traffic="passed"}
  / on(prefix, traffic_type) imperva_prefix_threshold_pps{scope="range"} > 0.8
```

