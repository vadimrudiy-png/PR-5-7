import argparse, json, collections

ap = argparse.ArgumentParser(description='Server JSONL log analyzer and filter')
ap.add_argument('--file', default='server/logs/app.jsonl')
ap.add_argument('--type', help='Filter by event msg (e.g. auth.ok, auth.fail, rate.limit, rbac.denied)')
ap.add_argument('--user', help='Filter by username')
ap.add_argument('--from-ts', dest='from_ts', help='Filter events >= ISO timestamp (e.g. 2026-11-30T00:00:00Z)')
ap.add_argument('--limit', type=int, default=15)
args = ap.parse_args()

events = [json.loads(line) for line in open(args.file, 'r', encoding='utf-8') if line.strip()]
by_type = collections.Counter(e.get('msg') for e in events)
security_alerts = [e for e in events if e.get('msg') in ('auth.fail', 'auth.fail.otp', 'rate.limit', 'rbac.denied', 'auth.token.invalid')]

print(f"Total log records: {len(events)}")
print("Events breakdown:", dict(by_type))
print(f"Security/Auth alerts count: {len(security_alerts)}")

filtered = events
if args.type:
    filtered = [e for e in filtered if e.get('msg') == args.type]
if args.user:
    filtered = [e for e in filtered if e.get('user') == args.user]
if args.from_ts:
    filtered = [e for e in filtered if e.get('ts', '') >= args.from_ts]

print(f"\nFiltered records ({len(filtered)} matched):")
for rec in filtered[-args.limit:]:
    print(" ", json.dumps(rec, ensure_ascii=False))
