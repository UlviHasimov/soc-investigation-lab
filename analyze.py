#!/usr/bin/env python3
"""Triage traditional Linux SSH authentication logs."""
import argparse
import ipaddress
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path

PATTERN = re.compile(r'^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+\S+\s+sshd(?:\[\d+\])?:\s+(Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)')

def analyze(lines, year, threshold=5, window=10):
    events, skipped = [], 0
    for number, line in enumerate(lines, 1):
        match = PATTERN.search(line)
        if not match:
            skipped += 1
            continue
        timestamp, outcome, user, address = match.groups()
        try:
            timestamp = datetime.strptime(f'{year} {timestamp}', '%Y %b %d %H:%M:%S')
            address = str(ipaddress.ip_address(address))
        except ValueError:
            skipped += 1
            continue
        events.append((timestamp, number, outcome, user, address))
    events.sort()
    failures, successes, users = Counter(), Counter(), defaultdict(Counter)
    recent, alerts = defaultdict(deque), {}
    for timestamp, number, outcome, user, address in events:
        if outcome == 'Accepted':
            successes[address] += 1
            continue
        failures[address] += 1
        users[address][user] += 1
        queue = recent[address]
        while queue and (timestamp - queue[0][0]).total_seconds() > window * 60:
            queue.popleft()
        queue.append((timestamp, number))
        if len(queue) >= threshold and address not in alerts:
            alerts[address] = (queue[0][0], timestamp, len(queue), number)
    return events, skipped, failures, successes, users, alerts

def report(result, source, year, threshold, window):
    events, skipped, failures, successes, users, alerts = result
    out = ['# SSH authentication triage report', '', f'- Input: `{Path(source).name}`', f'- Assumed year: {year}', f'- Detection rule: {threshold} failures from one IP within {window} minutes', f'- Parsed SSH events: {len(events)}; unparsed/other lines: {skipped}', '', '## Observations', '']
    if not failures:
        out.append('No matching failed SSH logins were found.')
    for address, count in failures.most_common():
        accounts = ', '.join(f'{name} ({n})' for name, n in users[address].most_common())
        out.append(f'- **{address}**: {count} failed, {successes[address]} accepted; targeted accounts: {accounts}.')
    out += ['', '## Successful sign-ins', '']
    accepted = [(timestamp, user, address, number) for timestamp, number, outcome, user, address in events if outcome == 'Accepted']
    if not accepted:
        out.append('No matching successful SSH logins were found.')
    for timestamp, user, address, number in accepted:
        out.append(f'- {timestamp}: **{user}** from **{address}** (input line {number}). Verify whether this sign-in was expected.')
    out += ['', '## Alerts', '']
    if not alerts:
        out.append('No source reached the configured threshold.')
    for address, (start, end, count, number) in sorted(alerts.items()):
        out.append(f'- **{address}**: {count} failures from {start} to {end}; threshold reached at input line {number}.')
    out += ['', '## Analyst next steps', '', '- Check original records and related login activity; an alert is a lead, not proof of an attack.', '- Confirm whether source addresses and accounts are expected. Investigate successful logins in context.', '- If suspicious, follow the incident response process and preserve relevant evidence.', '', '## Limitations', '', 'Supports traditional English syslog SSH login lines only. It does not parse journal JSON, compressed logs, time zones or year rollover. Logs may be incomplete or altered. Use only logs you are authorized to review.', '']
    return '\n'.join(out)

def json_report(result, source, year, threshold, window):
    events, skipped, failures, successes, users, alerts = result
    return {
        'input': Path(source).name,
        'assumed_year': year,
        'timezone': 'unspecified in source logs',
        'rule': {'failures': threshold, 'window_minutes': window},
        'parsed_events': len(events),
        'skipped_lines': skipped,
        'events': [
            {'timestamp': timestamp.isoformat(), 'line': line, 'outcome': outcome,
             'account': user, 'source_ip': address}
            for timestamp, line, outcome, user, address in events
        ],
        'sources': [
            {'source_ip': address, 'failed': failures[address],
             'accepted': successes[address], 'failed_accounts': dict(users[address])}
            for address in sorted(set(failures) | set(successes))
        ],
        'alerts': [
            {'source_ip': address, 'window_start': start.isoformat(),
             'threshold_reached_at': end.isoformat(), 'failures': count,
             'input_line': line}
            for address, (start, end, count, line) in sorted(alerts.items())
        ],
        'limitations': 'Triage only. Traditional SSH syslog format; year and timezone are not present in the input.',
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--year', type=int, required=True, help='Year of entries (traditional syslog omits it)')
    parser.add_argument('--threshold', type=int, default=5)
    parser.add_argument('--window-minutes', type=int, default=10)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--format', choices=('markdown', 'json'), default='markdown', help='Output format (default: markdown)')
    args = parser.parse_args()
    if args.threshold < 1 or args.window_minutes < 1 or not 1 <= args.year <= 9999:
        parser.error('year must be 1–9999 and threshold/window must be positive')
    try:
        with args.log.open(encoding='utf-8', errors='replace') as source:
            result = analyze(source, args.year, args.threshold, args.window_minutes)
        output = (json.dumps(json_report(result, args.log, args.year, args.threshold, args.window_minutes), indent=2) + '\n'
                  if args.format == 'json' else report(result, args.log, args.year, args.threshold, args.window_minutes))
        if args.output:
            args.output.write_text(output, encoding='utf-8')
        else:
            print(output)
    except OSError as error:
        parser.exit(1, f'Error: {error}\n')

if __name__ == '__main__':
    main()
