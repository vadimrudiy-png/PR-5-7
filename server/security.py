import time, os, bcrypt, jwt, pyotp, json
from typing import Optional

JWT_SECRET = os.environ.get('JWT_SECRET', 'dev-secret-change-me-32bytes-min')
JWT_ALG = 'HS256'
JWT_TTL = int(os.environ.get('JWT_TTL', '900'))
USERS_PATH = 'server/users.json'

def load_users():
    return json.load(open(USERS_PATH, 'r', encoding='utf-8')) if os.path.exists(USERS_PATH) else {}

USERS = load_users()

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())

def create_token(sub: str, role: str, ttl: Optional[int] = None) -> str:
    now = int(time.time())
    exp = now + (ttl if ttl is not None else JWT_TTL)
    return jwt.encode({"sub": sub, "role": role, "iat": now, "exp": exp}, JWT_SECRET, algorithm=JWT_ALG)

def decode_token(tok: str) -> dict:
    return jwt.decode(tok, JWT_SECRET, algorithms=[JWT_ALG])

def ensure_user(username: str) -> dict:
    user = USERS.get(username)
    if not user:
        raise ValueError('user_not_found')
    return user

def enable_totp(username: str) -> str:
    user = ensure_user(username)
    if user.get('totp_secret'):
        return user['totp_secret']
    secret = pyotp.random_base32()
    user['totp_secret'] = secret
    with open(USERS_PATH, 'w', encoding='utf-8') as f:
        json.dump(USERS, f, ensure_ascii=False, indent=2)
    return secret

def verify_totp(username: str, otp: Optional[str]) -> bool:
    user = ensure_user(username)
    secret = user.get('totp_secret')
    if not secret:
        return True
    if not otp:
        return False
    return pyotp.TOTP(secret).verify(otp, valid_window=1)
