"""Local, explainable consumer message review; no sender verification or verdict."""
import re
from nexus_checks import link_review

MAX_TEXT=4096
REFERENCE="https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"
# Fixed broad consumer warning categories, not a trained classifier.
RULES=(
    (r"\b(?:urgent|immediately|act now|final notice|last chance|within \d+ hours?)\b","Pressure to act","An unexpected deadline can make it harder to verify a request calmly."),
    (r"\b(?:password|otp|verification code|recovery code|pin number)\b","Sensitive information mentioned","Never send passwords or verification codes in response to a message."),
    (r"\b(?:payment|pay now|transfer money|gift cards?|processing fee|bank details)\b","Money or financial details","Check unexpected requests through a known official channel before paying."),
    (r"\b(?:won|winner|claim your prize|free prize|cash prize|lottery)\b","Prize or reward","Unexpected rewards may be used to encourage a response or payment."),
    (r"\b(?:account suspended|account locked|verify your account|unusual activity|suspicious activity)\b","Account problem","Open the organization's official app yourself instead of following the message."),
    (r"\b(?:install|remote access|screen sharing)\b","Software or access request","Do not install software or grant remote access based on unexpected messages."),
)
COMPILED=tuple((re.compile(p,re.I),title,why) for p,title,why in RULES)
URL=re.compile(r"https?://[^\s<>]{1,2048}",re.I)


def review_message(text):
    if not isinstance(text,str) or not text.strip() or len(text)>MAX_TEXT:
        raise ValueError("Enter 1–4096 characters")
    if any(ord(c)<32 and c not in "\r\n\t" for c in text):
        raise ValueError("Unsupported message format")
    findings=[{"title":title,"why":why} for p,title,why in COMPILED if p.search(text)]
    # Inspect at most ten URLs, without opening them or exposing raw contents.
    urls=list(URL.finditer(text))
    if urls:
        findings.append({"title":"Link included","why":"A link alone is not proof of fraud. Open the official site independently."})
        if any(link_review(m.group().rstrip(".,!?)"))["status"] in ("review","invalid") for m in urls[:10]):
            findings.append({"title":"Link structure needs review","why":"Some links have unusual structural properties. Verify independently; do not open them here."})
    # A link alone is informational, not a spam flag.
    flagged=any(r["title"]!="Link included" for r in findings)
    return {"status":"review" if flagged else "inconclusive","findings":findings,
            "next":"If unexpected, do not reply, click, pay or disclose information. Contact the organization using a known official channel.",
            "limitation":"English warning indicators only. Neither result establishes fraud or safety. Sender and message authenticity are not verified.",
            "reference":REFERENCE}
