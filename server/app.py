from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
import time, pyotp
from server.models import EchoIn, LoginIn, TokenOut
from server.security import verify_password, create_token, decode_token, ensure_user, enable_totp, verify_totp, USERS
from server.ratelimit import RateLimiter
from server.logger_setup import get_logger

app = FastAPI(title='Secure Net App')
logger = get_logger()
rl = RateLimiter()

app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True, allow_methods=['*'], allow_headers=['*'])

@app.get('/health')
def health():
    return {'ok': True, 'ts': int(time.time())}

@app.post('/echo-http')
def echo_http(req: Request, e: EchoIn):
    ip = req.client.host if req.client else '0.0.0.0'
    if not rl.allow_echo():
        logger.warning('rate.limit', extra={'extra': {'ip': ip, 'op': 'echo-http'}})
        raise HTTPException(status_code=429, detail='Too many requests (DDoS protection)')
    logger.info('echo.http', extra={'extra': {'ip': ip, 'len': len(e.msg)}})
    return {'echo': e.msg, 'client_ip': ip}

@app.post('/auth/login', response_model=TokenOut)
def login(req: Request, data: LoginIn):
    ip = req.client.host if req.client else '0.0.0.0'
    if not rl.allow_login(ip, data.username):
        logger.warning('rate.limit', extra={'extra': {'ip': ip, 'user': data.username, 'op': 'login'}})
        raise HTTPException(status_code=429, detail='Too many attempts')
    try:
        user = ensure_user(data.username)
    except Exception:
        logger.warning('auth.fail', extra={'extra': {'ip': ip, 'user': data.username, 'reason': 'unknown_user'}})
        raise HTTPException(status_code=401, detail='Invalid credentials')
    if not verify_password(data.password, user['pwd']):
        logger.warning('auth.fail', extra={'extra': {'ip': ip, 'user': data.username, 'reason': 'bad_password'}})
        raise HTTPException(status_code=401, detail='Invalid credentials')
    if not verify_totp(data.username, data.otp):
        logger.warning('auth.fail.otp', extra={'extra': {'ip': ip, 'user': data.username}})
        raise HTTPException(status_code=401, detail='OTP required or invalid')
    tok = create_token(data.username, user.get('role', 'user'))
    logger.info('auth.ok', extra={'extra': {'ip': ip, 'user': data.username, 'role': user.get('role', 'user')}})
    return TokenOut(access_token=tok)

@app.post('/auth/enable-mfa')
def mfa_enable(req: Request, data: LoginIn):
    ip = req.client.host if req.client else '0.0.0.0'
    user = ensure_user(data.username)
    if not verify_password(data.password, user['pwd']):
        raise HTTPException(status_code=401, detail='Invalid credentials')
    secret = enable_totp(data.username)
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=data.username, issuer_name='SecureNetApp')
    logger.info('mfa.enable', extra={'extra': {'ip': ip, 'user': data.username}})
    return {'secret': secret, 'otpauth_uri': uri}

def require_token(req: Request):
    ip = req.client.host if req.client else '0.0.0.0'
    auth = req.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        logger.warning('auth.token.missing', extra={'extra': {'ip': ip, 'path': req.url.path}})
        raise HTTPException(status_code=401, detail='Missing token')
    tok = auth.split(' ', 1)[1]
    try:
        return decode_token(tok)
    except Exception:
        logger.warning('auth.token.invalid', extra={'extra': {'ip': ip, 'path': req.url.path}})
        raise HTTPException(status_code=401, detail='Invalid or expired token')

def require_admin(req: Request, payload=Depends(require_token)):
    ip = req.client.host if req.client else '0.0.0.0'
    if payload.get('role') != 'admin':
        logger.warning('rbac.denied', extra={'extra': {'ip': ip, 'user': payload.get('sub'), 'role': payload.get('role'), 'path': req.url.path}})
        raise HTTPException(status_code=403, detail='Admin role required')
    return payload

@app.post('/echo-https')
def echo_https(req: Request, e: EchoIn, payload=Depends(require_token)):
    ip = req.client.host if req.client else '0.0.0.0'
    if not rl.allow_echo():
        logger.warning('rate.limit', extra={'extra': {'ip': ip, 'user': payload['sub'], 'op': 'echo-https'}})
        raise HTTPException(status_code=429, detail='Rate limited')
    logger.info('echo.https', extra={'extra': {'ip': ip, 'user': payload['sub'], 'len': len(e.msg)}})
    return {'user': payload['sub'], 'role': payload['role'], 'echo': e.msg}

@app.get('/whoami')
def whoami(payload=Depends(require_token)):
    return {'sub': payload['sub'], 'role': payload['role'], 'exp': payload['exp']}

@app.get('/admin/stats')
def admin_stats(payload=Depends(require_admin)):
    return {'admin': payload['sub'], 'registered_users': list(USERS.keys()), 'status': 'restricted_access_granted'}
