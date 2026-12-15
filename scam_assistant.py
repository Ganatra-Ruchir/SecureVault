"""Bounded, offline warning indicators. Not a trained model or authenticity check."""
import re
import unicodedata
from itertools import islice
from urllib.parse import urlsplit

from nexus_checks import link_review

MAX_TEXT = 4096
MAX_URLS = 10
REFERENCE = "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"

# Contextual rules: requests and threatened consequences, not merely mentions
# of money, an OTP or a security alert. These are development rules, not ML.
RULES = (
    (r"\b(?:urgent(?:ly)?|immediately|act now|final notice|last chance|within \d+ hours?)\b",
     "Pressure to act", "An unexpected deadline can prevent independent verification."),
    (r"\b(?:request(?:s|ed)? for|send|share|tell|provide|enter|give|submit|confirm|reply with)\s+(?:(?:your|the|a|us|me)\s+){0,3}(?:password|otp|verification code|recovery code|(?:upi )?pin(?: number)?)\b",
     "Sensitive information mentioned", "Never disclose passwords, PINs or verification codes to a requester."),
    (r"\b(?:pay now|transfer money|send (?:rs\.?\s*|₹|\d)|gift cards?|processing fee|redelivery fee|advance fee|registration fee)\b",
     "Money or financial details", "Verify an unexpected payment request using a known official channel."),
    (r"\b(?:won|winner|claim your prize|free prize|cash prize|lottery)\b",
     "Prize or reward", "Unexpected rewards may be used to induce payment or disclosure."),
    (r"\b(?:account (?:suspended|locked|blocked)|(?:account|netbanking).{0,45}(?:will be blocked|on hold|will be suspended)|verify your account|update (?:your )?(?:pan|kyc)|kyc.{0,40}(?:expired|blocked|update|suspend))\b",
     "Account problem", "Open the official bank or service app yourself; do not use the supplied link."),
    (r"\b(?:install|download).{0,45}(?:apk|app|software|anydesk|teamviewer)|\b(?:remote access|screen shar(?:e|ing))\b",
     "Software or access request", "Do not install unexpected apps or grant remote access."),
    (r"\b(?:parcel|courier|delivery|customs).{0,80}(?:on hold|incomplete address|redelivery fee|release fee|customs fee)\b",
     "Delivery pressure", "Check the shipment with the courier through its official app or website."),
    (r"\b(?:part[ -]time job|work from home|task job|daily earnings).{0,100}(?:earn|daily|whatsapp|telegram|deposit|recharge)\b",
     "Job or task offer", "Verify the employer independently. Never pay to unlock wages or tasks."),
    (r"\b(?:cbi|police|customs|cybercrime|enforcement directorate|digital arrest).{0,150}(?:money laundering|arrest|video call|do not disconnect|do not tell|don't tell|warrant)\b",
     "Authority impersonation", "End the call or chat and contact the agency using a verified public number."),
    (r"\b(?:lost my phone|new number|phone broke|changed my number).{0,120}(?:send|gpay|pay|transfer|money|urgent)\b",
     "Possible family impersonation", "Call the person on a previously known number before sending money."),
    (r"\b(?:enter|share|type|provide|use).{0,20}\b(?:upi\s+)?pin\b.{0,65}\b(?:receive|cashback|refund|credit)\b|\b(?:receive|cashback|refund).{0,65}\b(?:enter|share|type|provide)\b.{0,20}\b(?:upi\s+)?pin\b",
     "PIN to receive money", "A UPI PIN authorizes a payment or other protected operation; it is not needed merely to receive money."),
    (r"\b(?:bijli|electricity|power|utility).{0,100}(?:kaat|kat|cut|disconnect|disconnection).{0,90}(?:call|number|turant|pay|payment)\b",
     "Utility disconnection pressure", "Verify the bill in the official electricity provider's app or contact its known support number."),
    (r"(?:खाता|केवाईसी|kyc).{0,100}(?:बंद|ब्लॉक|अपडेट|सस्पेंड).{0,100}(?:लिंक|क्लिक|करें|जाएगा)|(?:વીજળી|ખાતું|એકાઉન્ટ|kyc).{0,80}(?:બંધ|બ્લોક|અપડેટ).{0,80}(?:લિંક|ક્લિક|કરો|કરવામાં)",
     "Account or service pressure in Hindi/Gujarati", "Verify through the official provider; do not follow the message link."),
    (r"\b(?:paise|paisa|rupaye).{0,45}(?:bhejo|transfer|jama karo)|\b(?:otp|upi pin).{0,30}(?:batao|bhejo|share karo|darj karo)\b|(?:ઓટીપી|upi pin).{0,40}(?:મોકલો|આપો|જણાવો)|(?:ओटीपी|upi pin).{0,40}(?:बताएं|भेजें|साझा करें)",
     "Credential or money request", "Do not share credentials or send money until independently verified."),
)
COMPILED = tuple((re.compile(p, re.I | re.S), title, why) for p, title, why in RULES)

# ASCII bare domains and explicit HTTP(S) URLs; never visit or resolve them.
# Avoid extracting domains from email addresses. Bare internationalized domains
# and arbitrary suffixes are not fully covered by this deliberately limited parser.
URL = re.compile(r"https?://[^\s<>]{1,2048}|(?<![\w@./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})(?::\d{1,5})?(?:/[^\s<>]{0,1800})?(?![\w@-])", re.I | re.ASCII)

# Small static set for brand-misuse indicators only. NOT a verified allowlist;
# matching these suffixes does not establish legitimacy or sender identity.
BRANDS = (
    (("hdfcbank", "hdfc-bank"), ("hdfcbank.com", "hdfcbank.bank.in")),
    (("sbi", "statebank"), ("sbi.co.in", "sbi.bank.in", "onlinesbi.sbi", "onlinesbi.com")),
    (("indiapost", "india-post"), ("indiapost.gov.in",)),
    (("icicibank", "icici-bank"), ("icicibank.com", "icici.bank.in")),
    (("axisbank", "axis-bank"), ("axisbank.com", "axisbank.bank.in")),
)
SHORTENERS = frozenset(("bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "wa.me", "t.me"))


def _under(host, root):
    return host == root or host.endswith("." + root)


def _link_indicators(value):
    raw = value.rstrip(".,!?);]}")
    explicit = raw.lower().startswith(("http://", "https://"))
    candidate = raw if explicit else "https://" + raw
    result = link_review(candidate)
    findings = []
    # Internationalized hostnames alone do not establish risk. Keep other
    # structural warnings and malformed URLs; do not hide them on IDNs.
    structural = [s for s in result["indicators"]
                  if not s.startswith("Internationalized hostname:")]
    if result["status"] == "invalid" or structural:
        findings.append(("Link structure needs review",
                         "The link has unusual or unsupported structural properties. Verify independently."))
    try:
        host = (urlsplit(candidate).hostname or "").rstrip(".").lower()
        path = urlsplit(candidate).path.lower()
    except ValueError:
        return findings
    for aliases, roots in BRANDS:
        if any(re.search(r"(?<![a-z0-9])" + re.escape(a) + r"(?![a-z0-9])", host) for a in aliases) and not any(_under(host, root) for root in roots):
            findings.append(("Possible brand impersonation", "A familiar brand appears in an unfamiliar domain. Open its official app or site independently."))
            break
    if host in SHORTENERS:
        findings.append(("Redirect or chat link included", "This link may hide its destination or move the conversation to another service."))
    if path.endswith(".apk"):
        findings.append(("Android installation file", "Do not install an unexpected APK; use a trusted app store."))
    return findings


def review_message(text):
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
        raise ValueError("Enter 1–4096 characters")
    if any(ord(c) < 32 and c not in "\r\n\t" for c in text):
        raise ValueError("Unsupported message format")
    normal = unicodedata.normalize("NFKC", text).casefold()
    if len(normal) > MAX_TEXT * 4:
        raise ValueError("Normalized message exceeds review limit")
    # Remove common invisible obfuscation characters in the wording copy only.
    normal = normal.translate(dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None))
    # Warnings inside legitimate OTP notices are not requests to disclose.
    # Mask only the narrow warning phrase, never the rest of the message.
    normal = re.sub(r"\b(?:do not|don't|never)\s+(?:share|send|disclose|tell|provide|give)\s+(?:(?:your|the|this|it|a)\s+){0,3}(?:otp|password|pin|verification code|recovery code)?\b", " ", normal)
    findings = [{"title": title, "why": why} for p, title, why in COMPILED if p.search(normal)]
    urls = list(islice(URL.finditer(text), MAX_URLS + 1))
    if urls:
        findings.append({"title": "Link included", "why": "A link alone is not proof of fraud."})
        for match in urls[:MAX_URLS]:
            for title, why in _link_indicators(match.group()):
                if not any(f["title"] == title for f in findings):
                    findings.append({"title": title, "why": why})
    if len(urls) > MAX_URLS:
        findings.append({"title": "Additional links not reviewed", "why": "Only the first ten detected links were inspected."})
    informational = {"Link included", "Additional links not reviewed", "Redirect or chat link included"}
    flagged = any(f["title"] not in informational for f in findings)
    return {"status": "review" if flagged else "inconclusive", "findings": findings,
            "next": "If unexpected, do not reply, click, pay or disclose information. Contact the organization using a known official channel.",
            "limitation": "Experimental contextual English, Hindi, Gujarati and Hinglish warning rules; limited domain coverage. Not a trained or independently validated classifier. Neither result establishes fraud or safety. Sender authenticity is not verified.",
            "reference": REFERENCE}
