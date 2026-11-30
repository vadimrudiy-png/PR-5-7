import argparse, requests
from requests.adapters import HTTPAdapter

BASE_HTTP = 'http://127.0.0.1:8080'
BASE_HTTPS = 'https://127.0.0.1:8443'

class SourceIPAdapter(HTTPAdapter):
    def __init__(self, source_ip='127.0.0.2', **kwargs):
        self.source_ip = source_ip
        super().__init__(**kwargs)
    def init_poolmanager(self, *args, **kwargs):
        kwargs['source_address'] = (self.source_ip, 0)
        return super().init_poolmanager(*args, **kwargs)

def get_session(src_ip='127.0.0.2'):
    s = requests.Session()
    s.mount('http://', SourceIPAdapter(src_ip))
    s.mount('https://', SourceIPAdapter(src_ip))
    return s

def login(user, password, ca, otp=None, silent=False):
    s = get_session()
    r = s.post(BASE_HTTPS + '/auth/login', json={'username': user, 'password': password, 'otp': otp}, verify=ca)
    if r.status_code != 200:
        if not silent:
            print('LOGIN FAIL:', r.status_code, r.text)
        return None, r
    return r.json()['access_token'], r

def echo(http: bool, msg: str, ca: str | None, user='alice', password='secret'):
    s = get_session()
    if http:
        r = s.post(BASE_HTTP + '/echo-http', json={'msg': msg})
    else:
        verify_arg = ca if ca else True
        tok, _ = login(user, password, verify_arg, silent=True)
        headers = {'Authorization': f'Bearer {tok}'} if tok else {}
        r = s.post(BASE_HTTPS + '/echo-https', json={'msg': msg}, headers=headers, verify=verify_arg)
    print(r.status_code, r.text)

def whoami(token, ca):
    s = get_session()
    r = s.get(BASE_HTTPS + '/whoami', headers={'Authorization': f'Bearer {token}'}, verify=ca)
    print('GET /whoami ->', r.status_code, r.text)

def admin_stats(token, ca):
    s = get_session()
    r = s.get(BASE_HTTPS + '/admin/stats', headers={'Authorization': f'Bearer {token}'}, verify=ca)
    print('GET /admin/stats ->', r.status_code, r.text)

def mfa_setup(user, password, ca):
    s = get_session()
    r = s.post(BASE_HTTPS + '/auth/enable-mfa', json={'username': user, 'password': password}, verify=ca)
    print(r.status_code, r.text)

def brute(user, wrong, ca):
    s = get_session()
    for i in range(1, int(wrong) + 1):
        r = s.post(BASE_HTTPS + '/auth/login', json={'username': user, 'password': 'wrong_password'}, verify=ca)
        print(f"Attempt #{i:02d}: HTTP {r.status_code} ({r.json().get('detail')})")
        if r.status_code == 429:
            print("[OK] Brute-force protection triggered (HTTP 429)!")
            break

def flood(count):
    s = get_session()
    ok_cnt, blocked_cnt = 0, 0
    for i in range(1, int(count) + 1):
        r = s.post(BASE_HTTP + '/echo-http', json={'msg': f'ping-{i}'})
        if r.status_code == 200:
            ok_cnt += 1
        elif r.status_code == 429:
            blocked_cnt += 1
            if blocked_cnt == 1:
                print(f"[OK] Rate-limit (DDoS protection) triggered at request #{i}: HTTP 429")
    print(f"Summary: total={count}, passed(200)={ok_cnt}, blocked(429)={blocked_cnt}")

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    p1 = sub.add_parser('echo'); p1.add_argument('--http', action='store_true'); p1.add_argument('--https', action='store_true'); p1.add_argument('--msg', required=True); p1.add_argument('--ca', default=None)
    p2 = sub.add_parser('login'); p2.add_argument('--user', required=True); p2.add_argument('--password', required=True); p2.add_argument('--ca', required=True)
    p3 = sub.add_parser('whoami'); p3.add_argument('--token', required=True); p3.add_argument('--ca', required=True)
    p3b = sub.add_parser('admin'); p3b.add_argument('--token', required=True); p3b.add_argument('--ca', required=True)
    p4 = sub.add_parser('mfa-setup'); p4.add_argument('--user', required=True); p4.add_argument('--password', required=True); p4.add_argument('--ca', required=True)
    p5 = sub.add_parser('mfa-login'); p5.add_argument('--user', required=True); p5.add_argument('--password', required=True); p5.add_argument('--otp', required=True); p5.add_argument('--ca', required=True)
    p6 = sub.add_parser('brute'); p6.add_argument('--user', required=True); p6.add_argument('--wrong', default=10); p6.add_argument('--ca', required=True)
    p7 = sub.add_parser('flood'); p7.add_argument('--count', default=35)
    args = ap.parse_args()
    if args.cmd == 'echo': echo(args.http, args.msg, args.ca)
    elif args.cmd == 'login': print(login(args.user, args.password, args.ca)[0])
    elif args.cmd == 'whoami': whoami(args.token, args.ca)
    elif args.cmd == 'admin': admin_stats(args.token, args.ca)
    elif args.cmd == 'mfa-setup': mfa_setup(args.user, args.password, args.ca)
    elif args.cmd == 'mfa-login': print(login(args.user, args.password, args.ca, otp=args.otp)[0])
    elif args.cmd == 'brute': brute(args.user, args.wrong, args.ca)
    elif args.cmd == 'flood': flood(args.count)
