"""
otp.py - pairing logic for the TrustScan agent.

Flow:
  create_request()  -> owner sees a popup (pending)
  approve()/deny()  -> owner decision; approve() creates the 6-digit code
  verify()          -> dashboard sends the code; a correct code returns a
                       temporary session token
  check_token()     -> the token is needed to read the software list
  revoke_token()    -> token is removed right after the scan

The code is only ever returned to the local popup/console (approve()).
It is never included in any network response.
"""
import hmac
import secrets
import threading
import time

PENDING_TTL = 90      # seconds the owner has to approve or deny
OTP_TTL = 120         # seconds the code stays valid after approval
MAX_ATTEMPTS = 3      # wrong codes allowed before the request is locked
LOCK_SECONDS = 300    # how long a requesting IP is blocked after a lock
SESSION_TTL = 300     # lifetime of the session token

TERMINAL = ("denied", "expired", "locked", "verified")


class PairingError(Exception):
    pass


class PairingManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._requests = {}   # request id -> dict
        self._tokens = {}     # token -> expiry time
        self._blocked = {}    # requester ip -> blocked until

    # ----------------------------------------------------------- helpers
    def _refresh(self, req, now):
        """Move a request to 'expired' if its time ran out."""
        if req["state"] == "pending" and now > req["pending_until"]:
            req["state"] = "expired"
        elif req["state"] == "approved" and now > req["code_until"]:
            req["state"] = "expired"
            req["code"] = None

    # ------------------------------------------------------------ public
    def create_request(self, ip):
        now = time.time()
        with self._lock:
            if self._blocked.get(ip, 0) > now:
                raise PairingError("This address is blocked for a few minutes after too many wrong codes.")
            for r in self._requests.values():
                self._refresh(r, now)
                if r["state"] in ("pending", "approved"):
                    raise PairingError("Another request is already waiting on this device.")
            rid = secrets.token_hex(8)
            req = {
                "id": rid,
                "ip": ip,
                "state": "pending",
                "created": now,
                "pending_until": now + PENDING_TTL,
                "code": None,
                "code_until": 0,
                "attempts_left": MAX_ATTEMPTS,
            }
            self._requests[rid] = req
            return dict(req)

    def approve(self, rid):
        """Owner clicked Approve. Returns the code (for the local screen only)."""
        now = time.time()
        with self._lock:
            req = self._requests.get(rid)
            if not req:
                raise PairingError("Unknown request.")
            self._refresh(req, now)
            if req["state"] != "pending":
                raise PairingError("This request is no longer waiting.")
            req["state"] = "approved"
            req["code"] = f"{secrets.randbelow(10 ** 6):06d}"
            req["code_until"] = now + OTP_TTL
            return req["code"]

    def deny(self, rid):
        with self._lock:
            req = self._requests.get(rid)
            if req and req["state"] in ("pending", "approved"):
                req["state"] = "denied"
                req["code"] = None

    def status(self, rid):
        """Safe to send over the network. Never contains the code."""
        now = time.time()
        with self._lock:
            req = self._requests.get(rid)
            if not req:
                return None
            self._refresh(req, now)
            if req["state"] == "pending":
                left = int(req["pending_until"] - now)
            elif req["state"] == "approved":
                left = int(req["code_until"] - now)
            else:
                left = 0
            return {
                "state": req["state"],
                "attempts_left": req["attempts_left"],
                "seconds_left": max(0, left),
            }

    def code_info(self, rid):
        """Local use only: what the popup needs to show."""
        now = time.time()
        with self._lock:
            req = self._requests.get(rid)
            if not req:
                return None
            self._refresh(req, now)
            return {
                "state": req["state"],
                "code": req["code"],
                "seconds_left": max(0, int(req["code_until"] - now)),
            }

    def verify(self, rid, code, ip):
        """Returns (ok, token, state, attempts_left)."""
        now = time.time()
        with self._lock:
            req = self._requests.get(rid)
            if not req or req["ip"] != ip:
                return False, None, "unknown", 0
            self._refresh(req, now)
            if req["state"] != "approved":
                return False, None, req["state"], req["attempts_left"]

            if hmac.compare_digest(str(code), req["code"] or ""):
                req["state"] = "verified"
                req["code"] = None
                token = secrets.token_urlsafe(24)
                self._tokens[token] = now + SESSION_TTL
                return True, token, "verified", req["attempts_left"]
            
            req["attempts_left"] -= 1
            if req["attempts_left"] <= 0:
                req["state"] = "locked"
                req["code"] = None
                self._blocked[ip] = now + LOCK_SECONDS
            return False, None, req["state"], req["attempts_left"]

    def check_token(self, token):
        now = time.time()
        with self._lock:
            exp = self._tokens.get(token)
            if not exp:
                return False
            if now > exp:
                del self._tokens[token]
                return False
            return True

    def revoke_token(self, token):
        with self._lock:
            self._tokens.pop(token, None)