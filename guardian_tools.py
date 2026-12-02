"""Local Guardian tools. No network, payments, phone access or account probing."""
from collections import deque
from decimal import Decimal, InvalidOperation
import re
from urllib.parse import urlsplit, parse_qsl

MAX_URI = 2048
MAX_NODES = 200
MAX_PATHS = 20
MAX_FACTORS = 20
UPI_ADDRESS = re.compile(r"[a-zA-Z0-9._-]{1,128}@[a-zA-Z0-9._-]{1,64}\Z")
AMOUNT = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,2})?\Z")
DLT = re.compile(r"[A-Z]{2}-[A-Z0-9]{6}(?:-[PSTG])?\Z")


def inspect_upi(uri):
    """Parse a pasted UPI pay URI. Never launch it or verify the recipient."""
    if not isinstance(uri, str) or not 1 <= len(uri) <= MAX_URI or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri):
        raise ValueError("Enter one complete UPI URI")
    try:
        p = urlsplit(uri)
        if p.scheme != "upi" or p.netloc != "pay" or p.path not in ("", "/") or p.fragment:
            raise ValueError("Only upi://pay intents are supported")
        if re.search(r"%(?![0-9a-fA-F]{2})", p.query):
            raise ValueError("Malformed encoding")
        fields = parse_qsl(p.query, keep_blank_values=True, strict_parsing=True,
                           max_num_fields=32, encoding="utf-8", errors="strict")
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Unsupported or malformed UPI payment URI") from exc
    data = {}
    for k, v in fields:
        if k in data or not k or any(ord(c) < 32 or ord(c) == 127 for c in k+v):
            raise ValueError("Duplicate or invalid payment field")
        data[k] = v
    payee = data.get("pa", "")
    if not UPI_ADDRESS.fullmatch(payee):
        raise ValueError("Payment recipient is missing or unsupported")
    currency = data.get("cu", "INR")
    if currency != "INR":
        raise ValueError("Unsupported currency")
    amount = data.get("am")
    if amount is not None:
        if not AMOUNT.fullmatch(amount):
            raise ValueError("Invalid payment amount")
        try:
            amount = Decimal(amount)
            if amount <= 0:
                raise ValueError("Payment amount must be positive")
        except InvalidOperation as exc:
            raise ValueError("Invalid amount") from exc
    return {"direction": "send", "amount": format(amount, ".2f") if amount is not None else None,
            "currency": currency, "payee": payee, "verified": False,
            "action": "This intent requests money to be SENT, not received. Verify the recipient in your payment app. Do not enter a PIN to receive money."}


def inspect_sender(header):
    """Syntax only. A matching sender header is not proof of authenticity."""
    if not isinstance(header, str) or len(header) > 32:
        raise ValueError("Invalid sender header")
    if DLT.fullmatch(header):
        suffix = header[-1] if header.count("-") == 2 else None
        return {"format": "dlt-like", "category": {"P":"promotional","S":"service","T":"transactional","G":"government"}.get(suffix), "verified": False}
    if re.fullmatch(r"(?:\+91)?[6-9][0-9]{9}", header):
        return {"format": "mobile-number", "category": None, "verified": False}
    return {"format": "unknown", "category": None, "verified": False}


CALL_ACTIONS = {
    "otp": "Do not disclose any OTP, password or PIN. Contact the organization independently.",
    "remote": "Do not install apps or allow screen sharing or remote control.",
    "arrest": "End the call. Verify the claimed authority using a trusted public contact.",
    "payment": "Do not transfer money under pressure. Verify the recipient independently.",
    "secrecy": "Speak with someone you trust. Do not isolate yourself at the caller's request.",
}


def call_coach(selected):
    if not isinstance(selected, (list, tuple, set, frozenset)) or any(not isinstance(x, str) or x not in CALL_ACTIONS for x in selected):
        raise ValueError("Unknown call warning sign")
    actions = [action for key, action in CALL_ACTIONS.items() if key in selected]
    return {"status": "review" if actions else "inconclusive", "actions": actions,
            "limitation": "Based only on your answers. No caller identity, audio or phone metadata checked."}


def recovery_blast_radius(paths, compromised):
    """Compute closure over user-confirmed AND/OR recovery paths.

    paths maps an account label to alternative sets of required factor labels.
    Each nonempty path is sufficient only when all its factors are compromised.
    No inference, network lookup or credential storage occurs.
    """
    if not isinstance(paths, dict) or len(paths) > MAX_NODES:
        raise ValueError("Invalid account graph")
    def label(x):
        return isinstance(x, str) and 1 <= len(x) <= 128 and x.strip() == x and all(ord(c) >= 32 and ord(c) != 127 for c in x)
    if not isinstance(compromised, (list, tuple, set, frozenset)) or len(compromised) > MAX_NODES or not all(label(x) for x in compromised):
        raise ValueError("Invalid initial factors")
    checked = {}
    for account, alternatives in paths.items():
        if not label(account) or not isinstance(alternatives, (list, tuple)) or len(alternatives) > MAX_PATHS:
            raise ValueError("Invalid account or alternatives")
        checked[account] = []
        for factors in alternatives:
            if not isinstance(factors, (list, tuple, set, frozenset)) or not 1 <= len(factors) <= MAX_FACTORS or not all(label(x) for x in factors):
                raise ValueError("Invalid recovery path")
            checked[account].append(frozenset(factors))
    reached = set(compromised)
    waves = []
    while True:
        wave = sorted(account for account, alternatives in checked.items()
                      if account not in reached and any(p <= reached for p in alternatives))
        if not wave:
            break
        waves.append(wave)
        reached.update(wave)
    return {"affected": sorted(set(checked) & reached), "waves": waves,
            "limitation": "Scenario based on supplied recovery paths; omitted paths can change the result."}


class PaymentRiskWindow:
    """Session-only, manually supplied risk metadata. No OS monitoring."""
    KINDS = frozenset(("message", "call", "qr", "apk"))
    def __init__(self):
        self.events = deque(maxlen=128)
        self.last = 0

    def _time(self, now):
        if type(now) is not int or now < self.last:
            raise ValueError("Use a nondecreasing integer clock")
        self.last = now
        while self.events and now - self.events[0][0] >= 86400:
            self.events.popleft()

    def add(self, now, kind, high_risk):
        if kind not in self.KINDS or type(high_risk) is not bool:
            raise ValueError("Invalid risk event")
        self._time(now)
        self.events.append((now, kind, high_risk))

    def check_payment(self, now):
        self._time(now)
        reasons = sorted({kind for t, kind, high in self.events if high and now-t <= 1800})
        return {"pause": bool(reasons), "reasons": reasons,
                "action": "Pause and verify the recipient independently." if reasons else "No recent high-risk event recorded; this does not establish safety."}


def incident_steps(kind):
    """Offline, user-controlled response guidance; does not contact anyone."""
    if kind not in ("payment", "credentials", "remote-access", "other"):
        raise ValueError("Unknown incident category")
    common = ["Stop interacting with the suspected scammer.",
              "Use another trusted device or independently verified contact to reach your bank or provider.",
              "Preserve messages, transaction references and screenshots privately.",
              "For financial cyber fraud in India, contact 1930 and report at cybercrime.gov.in."]
    extra = {
        "payment": "Contact your bank/payment provider immediately to request a freeze or dispute.",
        "credentials": "From a trusted device, change affected passwords, revoke sessions and review recovery factors.",
        "remote-access": "Disconnect the affected device from the network and seek trusted technical assistance.",
        "other": "Ask a trusted person or appropriate support service for assistance.",
    }
    return [common[0], extra[kind], *common[1:]]
