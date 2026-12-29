#!/usr/bin/env python3

from typing import Union
import datetime
import argparse
import calendar
import logging
import math
import os
import re
import time
import urllib.parse

import dateutil.parser
import requests
from requests.exceptions import HTTPError

IMPERVA_API_ID = os.environ.get('IMPERVA_API_ID')
IMPERVA_API_KEY = os.environ.get('IMPERVA_API_KEY')
IMPERVA_ACC_ID = os.environ.get('IMPERVA_ACC_ID')
SLACK_BOT_TOKEN = os.environ.get('SLACK_BOT_TOKEN')
BASE_IMPERVA_URL = 'https://my.imperva.com'
# (connect, read) in seconds. Without it a silent connection blocks the watch loop forever
REQUEST_TIMEOUT = (5, 30)

# /api/v1/infra/stats only returns series for traffic types that had traffic, labelled by
# `trafficType` (lowercase). Types overlap (e.g. SYN is part of TCP), so TOTAL is queried separately.
STATS_TRAFFIC_TYPES = ('UDP', 'TCP', 'DNS', 'DNS_RESPONSE', 'ICMP', 'SYN', 'FRAG', 'LARGE_SYN',
                       'NTP', 'SSDP', 'GENERAL', 'NETFLOW')
STATS_TRAFFIC = ('Passed', 'Blocked')
STATS_METRICS = {'pps': 'pps', 'bw': 'bps'}
# the stats API rejects time ranges of 24h or longer
STATS_MAX_WINDOW = 86400 - 1
THRESHOLD_SCOPES = {'ipRangeThresholds': 'range', 'singleIpThresholds': 'single_ip'}
THRESHOLD_GROUPS = {'ppsThresholds': 'pps', 'bandwidthThresholds': 'bps'}
# Security policy thresholds are display strings, e.g. '11.0K PPS', '0.4K PPS', '1700.0 Mbps'
THRESHOLD_RE = re.compile(r'^\s*([\d.]+)\s*([KMG]?)\s*(PPS|BPS)\s*$', re.IGNORECASE)
SI_MULTIPLIERS = {'': 1, 'K': 1e3, 'M': 1e6, 'G': 1e9}


def make_imperva_request(endpoint: str, method: str, data={}, params={}) -> dict:
    headers = {
        'x-API-Key': IMPERVA_API_KEY,
        'x-API-Id': IMPERVA_API_ID,
        'Content-type': 'application/json'
    }
    with requests.Session() as imperva:
        response = imperva.request(
            method=method,
            url=endpoint,
            data=data,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT
        )
        response.raise_for_status()

        data: dict = response.json()
        # https://docs.imperva.com/bundle/api-docs/page/api/api-overview-v1.htm
        # v1 responses carry a `res` code, v3 responses don't
        if data.get("res", 0) != 0:
            error = data["res_message"]
            raise HTTPError(
                f"Request to URL {endpoint} failed with error: {error}"
            )

        return data


def unix_timestamp(time_string=None):
    if time_string:
        return calendar.timegm(dateutil.parser.parse(time_string).utctimetuple())
    else:
        return calendar.timegm(datetime.datetime.now(datetime.UTC).utctimetuple())


def describe_event(ev: dict):
    description = (
        f'Imperva event `{ev["eventType"]} {ev["eventTarget"]}` happened at `{ev["eventTime"]}`')

    if ev.get('suspectedTarget'):
        description += '\nPossible attack target: `{} via {}`'.format(
            ev['suspectedTarget'].get('DST_IP'),
            ev['suspectedTarget'].get('DST_PORT_PROTOCOL')
        )

    if ev['eventType'].startswith('DDOS_STOP'):
        description += '\nAttack summary: `bwTotal: {}` `bwBlocked: {}` `ppsTotal: {}` `ppsBlocked: {}`'.format(
            ev.get('bwTotal'),
            ev.get('bwBlocked'),
            ev.get('ppsTotal'),
            ev.get('ppsBlocked')
        )
    LOG.info(description)

    dashboard_url = f'{BASE_IMPERVA_URL}/infra-protect/dashboard/ip-range/v3?'
    dashboard_url += urllib.parse.urlencode({
        'series': 'Blocked',
        'vb': 'Traffic',
        'accountId': IMPERVA_ACC_ID,
        'rangeIp': ev['eventTarget'],
        'rs':  1000 * (unix_timestamp(ev["eventTime"]) - 480),
        're': 1000 * (unix_timestamp() + 480)
    })
    return f'{description} \nDashboard: <{dashboard_url}|{ev["eventTarget"]}>'


def get_imperva_top_target(ev: dict, end_time: int):
    target = {}

    endpoint = f'{BASE_IMPERVA_URL}/api/v1/infra/top-table'
    for data_type in ['DST_IP', 'DST_PORT_PROTOCOL']:
        try:
            params = {
                'account_id': IMPERVA_ACC_ID,
                'start': unix_timestamp(ev['eventTime']) * 1000,
                'end': end_time,
                'metric_type': 'PPS',
                'mitigation_type': 'BLOCK',
                'aggregation_type': 'PEAK',
                'range_type': 'BGP',
                'ip_range': ev['eventTarget'],
                'data_type': data_type
            }
            json_response = make_imperva_request(
                endpoint, method="post", params=params
            )

            stats = json_response.get('stats', [])
            if stats:
                target[data_type] = stats[0]['object']
        except Exception as e:
            LOG.exception(e)
    return target


def get_imperva_events(prefixes, check_interval, get_top=False):
    events, err = [], False

    epoch_time = unix_timestamp()
    start_time = (epoch_time - check_interval) * 1000
    end_time = epoch_time * 1000

    endpoint = f'{BASE_IMPERVA_URL}/api/v1/infra/events'
    try:
        params = {
            'account_id': IMPERVA_ACC_ID,
            'ip_prefix': prefixes,
            'start': start_time,
            'end': end_time
        }
        json_response = make_imperva_request(
            endpoint, method="post", params=params
        )

        if json_response.get('events'):
            for ev in sorted(json_response['events'], key=lambda t: t.get('eventTime', 0)):
                if ev['eventType'].startswith('DDOS'):
                    if get_top and ev['eventType'].startswith('DDOS_START'):
                        ev['suspectedTarget'] = get_imperva_top_target(
                            ev, end_time)
                    events.append(ev)
    except Exception as e:
        LOG.exception(e)
        err = True
    return events, err


def parse_threshold(value) -> tuple[str, float]:
    """Parse a policy threshold like '11.0K PPS' or '1700.0 Mbps' into ('pps' | 'bps', value)."""
    match = THRESHOLD_RE.match(str(value))
    if not match:
        raise ValueError(f'unrecognized threshold value: {value!r}')
    number, multiplier, unit = match.groups()
    return unit.lower(), float(number) * SI_MULTIPLIERS[multiplier.upper()]


def get_imperva_thresholds(prefix) -> list[tuple[str, str, str, float]]:
    """Returns (scope, traffic_type, unit, value) for every threshold in the prefix's security policy."""
    endpoint = f'{BASE_IMPERVA_URL}/api/prov/v3/ddos-protection/security-policy'
    policy = make_imperva_request(
        endpoint, method="get", params={'assetId': prefix, 'isProtectedIp': 'false'}
    )

    thresholds = []
    for scope_key, scope in THRESHOLD_SCOPES.items():
        for group_key, unit in THRESHOLD_GROUPS.items():
            for traffic_type, value in policy.get(scope_key, {}).get(group_key, {}).items():
                if str(value).strip() == '*':
                    # no threshold configured
                    thresholds.append((scope, traffic_type, unit, math.inf))
                    continue
                try:
                    value_unit, parsed = parse_threshold(value)
                    if value_unit != unit:
                        raise ValueError(f'expected {unit}, got {value!r}')
                except ValueError as e:
                    LOG.warning(f'{prefix} {scope} {traffic_type}: {e}')
                    continue
                thresholds.append((scope, traffic_type, unit, parsed))
    return thresholds


def get_imperva_traffic_peaks(prefix, traffic, start, end) -> dict[tuple[str, str], float]:
    """Peak value per (traffic_type, 'pps' | 'bps') of one prefix's Passed/Blocked traffic
    between start and end (ms). Types without traffic in the window are reported as 0.

    Peaks are used because the newest points are reported as 0 until Imperva catches up
    (~2-3 min), so the latest point isn't reliable.
    """
    peaks = {(traffic_type, unit): 0
             for traffic_type in ('TOTAL',) + STATS_TRAFFIC_TYPES
             for unit in STATS_METRICS.values()}

    for traffic_types in (None, ','.join(STATS_TRAFFIC_TYPES)):
        params = {
            'account_id': IMPERVA_ACC_ID,
            'ip_prefix': prefix,
            'traffic': traffic,
            'start': start,
            'end': end
        }
        if traffic_types:
            params['traffic_type'] = traffic_types
        json_response = make_imperva_request(
            f'{BASE_IMPERVA_URL}/api/v1/infra/stats', method="post", params=params
        )

        for stat in json_response.get('stats') or []:
            for series in stat.get('payload', []):
                unit = STATS_METRICS.get(series.get('metric'))
                # filtered responses also carry a duplicate traffic=total series
                if unit is None or series.get('traffic') != traffic.lower():
                    continue
                if series.get('directionType', 'INGRESS') != 'INGRESS':
                    continue
                if traffic_types:
                    if 'trafficType' not in series:
                        continue
                    traffic_type = series['trafficType'].upper()
                else:
                    traffic_type = 'TOTAL'

                series_start, series_interval = int(series['startTime']), int(series['interval'])
                for i, value in enumerate(series.get('data', [])):
                    # ignore points outside the window in case the API widens the requested range
                    if value is None or not start <= series_start + i * series_interval <= end:
                        continue
                    peaks[(traffic_type, unit)] = max(peaks.get((traffic_type, unit), 0), value)
    return peaks


def slack_notify(notification, slack_room, slack_team):
    if slack_team:
        notification = f'{slack_team} {notification}'
    try:
        response = requests.post('https://slack.com/api/chat.postMessage',
                                 headers={'Content-type': 'application/json',
                                          'Authorization': f'Bearer {SLACK_BOT_TOKEN}'},
                                 json={'channel': f'#{slack_room}', 'text': notification},
                                 timeout=REQUEST_TIMEOUT)
        if response.ok and response.json().get('ok'):
            LOG.info(f'Notified #{slack_room}')
        else:
            LOG.error(
                f'Slack API error: {response.status_code} {response.text}')
    except Exception as e:
        LOG.exception(e)


def prom_init(prefixes, prom_port, prom_init_hours):
    from prometheus_client import start_http_server, generate_latest, Gauge, Counter

    prom: dict[str, Union[Gauge, Counter]] = {
        'ddos_status': Gauge('imperva_prefix_ddos_status', '1 when the prefix is under attack', ['prefix']),
        'ddos_total': Counter('imperva_prefix_ddos', 'Recorded attacks on the prefix', ['prefix']),
        'failure_duration': Gauge('imperva_api_failure_duration', 'Time without any Imperva data in seconds'),
        'errors_total': Counter('imperva_api_errors', 'Total errors while querying Imperva API'),
        'traffic_pps': Gauge('imperva_prefix_traffic_pps',
                             'Peak packets per second over the last poll window',
                             ['prefix', 'traffic', 'traffic_type']),
        'traffic_bps': Gauge('imperva_prefix_traffic_bps',
                             'Peak bits per second over the last poll window',
                             ['prefix', 'traffic', 'traffic_type']),
        'traffic_last_success': Gauge('imperva_traffic_last_success_timestamp_seconds',
                                      'Unix time of the last successful traffic metrics update',
                                      ['prefix']),
        'threshold_pps': Gauge('imperva_prefix_threshold_pps',
                               'Security policy mitigation threshold in packets per second',
                               ['prefix', 'scope', 'traffic_type']),
        'threshold_bps': Gauge('imperva_prefix_threshold_bps',
                               'Security policy mitigation threshold in bits per second',
                               ['prefix', 'scope', 'traffic_type'])
    }

    for metric in prom.keys():
        if metric.startswith('ddos'):
            for prefix in prefixes:
                generate_latest(prom[metric].labels(prefix=prefix))
        else:
            generate_latest(prom[metric])

    last_events, err = get_imperva_events(prefixes, prom_init_hours * 3600)
    if err:
        LOG.error(
            f'Unable to load historical context from Imperva for last {prom_init_hours}h')
    else:
        LOG.info(
            f'Seeded Prometheus metrics with {prom_init_hours}h of Imperva context.')
    for event in last_events:
        prom_push_event(prom, event)

    LOG.info(f'Exporting Prometheus metrics on :{prom_port}')
    start_http_server(prom_port)
    return prom


def prom_push_event(prom, event):
    ddos_gauge = 0
    if event['eventType'].startswith('DDOS_START'):
        prom['ddos_total'].labels(prefix=event['eventTarget']).inc()
        ddos_gauge = 1
    prom['ddos_status'].labels(prefix=event['eventTarget']).set(ddos_gauge)


def prom_update_thresholds(prom, prefixes) -> bool:
    ok = True
    for prefix in prefixes:
        try:
            thresholds = get_imperva_thresholds(prefix)
        except Exception as e:
            LOG.exception(e)
            prom['errors_total'].inc()
            ok = False
            continue
        for scope, traffic_type, unit, value in thresholds:
            prom[f'threshold_{unit}'].labels(
                prefix=prefix, scope=scope, traffic_type=traffic_type).set(value)
    return ok


def prom_update_traffic(prom, prefixes, interval, overlap, last_success):
    """Update traffic peaks per prefix, all-or-nothing so a prefix's series are never half stale.

    `last_success` maps prefix -> unix time of its last successful update and is updated in place.
    After failures the window reaches back to the last success, so traffic dropped during an
    outage still shows up once as a peak after recovery.
    """
    now = unix_timestamp()
    for prefix in prefixes:
        window = max(interval, now - last_success.get(prefix, now)) + overlap
        if window > STATS_MAX_WINDOW:
            LOG.warning(f'No traffic data for {prefix} in {window - overlap}s, '
                        f'catching up on the last {STATS_MAX_WINDOW}s only')
            window = STATS_MAX_WINDOW
        start, end = (now - window) * 1000, now * 1000

        try:
            results = {traffic: get_imperva_traffic_peaks(prefix, traffic, start, end)
                       for traffic in STATS_TRAFFIC}
        except Exception as e:
            # keep the previous values rather than reporting a false zero,
            # imperva_traffic_last_success_timestamp_seconds tells they are stale
            LOG.exception(e)
            prom['errors_total'].inc()
            continue

        for traffic, peaks in results.items():
            for (traffic_type, unit), value in peaks.items():
                prom[f'traffic_{unit}'].labels(
                    prefix=prefix, traffic=traffic.lower(), traffic_type=traffic_type).set(value)
        last_success[prefix] = now
        prom['traffic_last_success'].labels(prefix=prefix).set(now)


def watch_loop(prefixes, interval, overlap, threshold, prom_port, prom_init_hours, slack_room, slack_team,
               traffic_metrics=False, policy_refresh=3600):
    if prom_port:
        prom = prom_init(prefixes, prom_port, prom_init_hours)
    if slack_room:
        LOG.info(f'Will notify Slack channel #{slack_room} about new events')
    LOG.info(
        f'Monitoring events for {prefixes} every {interval}s with {overlap}s overlap')
    if traffic_metrics:
        LOG.info(f'Exporting traffic metrics, refreshing thresholds every {policy_refresh}s')

    err_count, missed_beat_multiplier = 0, 1
    last_events = {}
    thresholds_updated = float('-inf')
    traffic_last_success = {}
    if traffic_metrics:
        # 0 until the first successful update, so a staleness alert fires if it never succeeds
        for prefix in prefixes:
            prom['traffic_last_success'].labels(prefix=prefix).set(0)

    while True:
        if traffic_metrics:
            # thresholds rarely change, retry on the next poll if any prefix failed
            if time.monotonic() - thresholds_updated >= policy_refresh:
                if prom_update_thresholds(prom, prefixes):
                    thresholds_updated = time.monotonic()
            prom_update_traffic(prom, prefixes, interval, overlap, traffic_last_success)

        events, err = get_imperva_events(
            prefixes, missed_beat_multiplier * interval + overlap, get_top=True)

        if err:
            err_count += 1
            missed_beat_multiplier += 1
            if prom_port:
                prom['errors_total'].inc()
                prom['failure_duration'].set(missed_beat_multiplier * interval)
        elif err_count > 0:
            err_count, missed_beat_multiplier = 0, 1
            if prom_port:
                prom['failure_duration'].set(0)
            LOG.info('Recovered from failure and caught up with missed time frames')

        if err_count >= threshold:
            message = (
                f'Imperva API consecutive error count reached configured threshold: `{err_count}`')
            LOG.error(message)
            if slack_room:
                slack_notify(message, slack_room, slack_team)
            err_count = 0

        for event in events:
            event_time = unix_timestamp(event['eventTime'])
            event_target = str(event['eventTarget'])
            event_type = str(event['eventType'])
            
            last_event = last_events.get(event_target, {})
            last_event_time = last_event.get('eventTime', 0)
            last_event_type = last_event.get('eventType', 'PLACEHOLDER')

            if event_time > last_event_time or (
                # in case DDOS_START and DDOS_STOP events have identical timestamps
                event_time == last_event_time and event_type != last_event_type
            ):
                event_description = describe_event(event)
                last_events.update({event_target: {'eventTime': event_time, 'eventType': event_type}})
                if slack_room:
                    slack_notify(event_description, slack_room, slack_team)
                if prom_port:
                    prom_push_event(prom, event)
            else:
                LOG.debug(
                    f'Already registered `{event["eventType"]} {event["eventTarget"]}` at `{event["eventTime"]}`')
        time.sleep(interval)


def parse_args():
    parser = argparse.ArgumentParser(
        description='Check DDoS events on prefixes protected by Imperva',
        epilog='required env vars: IMPERVA_API_ID, IMPERVA_API_KEY, IMPERVA_ACC_ID')

    parser.add_argument('prefix', action='append', nargs='+',
                        help='ip prefix(es), separated by space')
    parser.add_argument('-w', '--watch', action='store_true',
                        help='keep running and and collect events continuously')
    parser.add_argument('-i', '--interval', type=int, metavar='N',
                        default=300, help='check last N seconds, default: 300')
    parser.add_argument('-o', '--overlap', type=int, metavar='N', default=300,
                        help='compensate latency and event reporting delays, default: 300 sec (watch mode only)')
    parser.add_argument('-t', '--threshold', type=int, metavar='N', default=100,
                        help='report after N fails, default: 100 (watch mode only)')
    parser.add_argument('-v', '--debug', action='store_true',
                        help='enable debug output')

    prom = parser.add_argument_group(
        'Prometheus metrics (watch mode only, needs prometheus_client module)')
    prom.add_argument('--prom-port', type=int, metavar='PORT',
                      help='export Prometheus metrics on this port')
    prom.add_argument('--prom-init-hours', type=int, metavar='N', default=24,
                      help='preload N hours of historical context, default: 24')
    prom.add_argument('--traffic-metrics', action='store_true',
                      help='export passed/blocked traffic and security policy thresholds per traffic type')
    prom.add_argument('--policy-refresh', type=int, metavar='N', default=3600,
                      help='refresh security policy thresholds every N seconds, default: 3600')

    slack = parser.add_argument_group('Slack notifications (watch mode only)')
    slack.add_argument('--slack-room', metavar='room-name',
                       help='send event notifications to this Slack channel, SLACK_BOT_TOKEN env must be set')
    slack.add_argument('--slack-team', metavar='<!subteam^ID|@team>',
                       help='mention this team in the Slack notification')
    return parser.parse_args()


def validate_args(args):
    assert IMPERVA_API_ID, "Please set IMPERVA_API_ID"
    assert IMPERVA_API_KEY, "Please set IMPERVA_API_KEY"
    assert IMPERVA_ACC_ID, "Please set IMPERVA_ACC_ID"
    if args.prom_port or args.slack_room:
        # Slack notifications and Prometheus metrics need watch mode (-w)
        assert args.watch, "Please set the -w flag to use Prometheus or Slack integrations"
    if args.traffic_metrics:
        assert args.prom_port, "Please set --prom-port to export traffic metrics"
        assert args.interval + args.overlap <= STATS_MAX_WINDOW, \
            "Traffic metrics need --interval + --overlap under 24h"
    if args.slack_room:
        # Slack app bot token is required to send notifications
        assert SLACK_BOT_TOKEN, "Please set the SLACK_BOT_TOKEN var to send notifications"


def main():
    args = parse_args()
    validate_args(args)
    prefixes = args.prefix[0]

    logging.basicConfig(format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
                        level=logging.DEBUG if args.debug else logging.INFO)
    global LOG
    LOG = logging.getLogger(__name__)

    if args.watch:
        watch_loop(prefixes, args.interval, args.overlap, args.threshold,
                   args.prom_port, args.prom_init_hours, args.slack_room, args.slack_team,
                   args.traffic_metrics, args.policy_refresh)
    else:
        events, err = get_imperva_events(prefixes, args.interval)
        if not err:
            for event in events:
                describe_event(event)
        else:
            LOG.error('Unable to fetch data from Imperva API')


if __name__ == "__main__":
    main()
