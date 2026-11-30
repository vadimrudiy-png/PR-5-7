import argparse, time, statistics, requests, urllib3
urllib3.disable_warnings()

BASE_HTTP = 'http://127.0.0.1:8080'
BASE_HTTPS = 'https://127.0.0.1:8443'

def run(n, https, ca):
    lat = []
    url = (BASE_HTTPS if https else BASE_HTTP) + '/echo-http'
    t_total_start = time.perf_counter()
    for _ in range(n):
        t = time.perf_counter()
        r = requests.post(url, json={'msg': 'benchmark_payload_test'}, verify=ca if https else True, headers={'Connection': 'close'})
        r.raise_for_status()
        lat.append((time.perf_counter() - t) * 1000)
    total_sec = time.perf_counter() - t_total_start
    p50 = statistics.median(lat)
    p95 = statistics.quantiles(lat, n=20)[18]
    avg = statistics.mean(lat)
    rps = n / total_sec
    print(f"{('HTTPS (TLS 1.3)' if https else 'HTTP (Plain)'):15s} | n={n} | avg={avg:.2f} ms | p50={p50:.2f} ms | p95={p95:.2f} ms | throughput={rps:.1f} req/s")

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--n', type=int, default=200)
    ap.add_argument('--https', action='store_true')
    ap.add_argument('--ca', default='server/certs/ca.crt')
    a = ap.parse_args()
    run(a.n, a.https, a.ca)
