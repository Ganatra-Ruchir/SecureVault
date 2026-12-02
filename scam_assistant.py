"""Local consumer warning-sign review. Not a fraud verdict or sender check.

Explicit pasted text only; no network, link visits, inbox access, raw output,
or persistence. Fixed educational rules; no learned phishing probability.
"""
import re
import unicodedata

MAX_TEXT=8000
SOURCE="https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"

RULES=(
    ("secrets",r"\b(?:password|passcode|otp|verification code|recovery code|one.time code|security code)\b",
     "Sensitive sign-in information mentioned","Never send passwords or one-time codes in response to a message. Use the provider's own app or website."),
    ("pressure",r"\b(?:urgent|immediately|act now|final notice|last chance|within \d+ hours?|limited time)\b",
     "Pressure or a deadline","Urgency can discourage careful checking. Take time to verify through a known official channel."),
    ("payment",r"\b(?:gift cards?|wire transfer|crypto(?:currency)?|payment|transfer money|processing fee)\b",
     "Payment-related wording","Do not send money based only on a message. Verify the request independently with the organization."),
    ("reward",r"\b(?:prize|lottery|winner|claim your|won a|cash reward)\b",
     "Reward or prize wording","Unexpected prizes and offers deserve independent verification, especially when payment or personal data is requested."),
    ("access",r"\b(?:remote access|screen shar(?:e|ing)|install (?:an |the )?app|download (?:an |the )?app)\b",
     "Software or remote-access wording","Do not install software or allow remote access at the request of an unexpected sender."),
    ("account",r"\b(?:account suspended|account locked|verify your account|unusual activity|security alert)\b",
     "Account-security wording","Open the official app or website independently to check your account. Do not use the message's link."),
)
COMPILED=tuple((key,re.compile(pattern),title,advice) for key,pattern,title,advice in RULES)
LINK=re.compile(r"\bhttps?://",re.I)
LIMITATION="These are wording indicators, not proof of fraud. Legitimate messages may contain them; scams may contain none. Sender identity and link safety are not checked."


def review_message(text):
    if not isinstance(text,str) or not text.strip() or len(text)>MAX_TEXT:
        return {"status":"unavailable","findings":[],"action":"Enter a redacted message within the 8,000-character limit.","limitation":LIMITATION}
    normal=unicodedata.normalize("NFKC",text).casefold()
    findings=[{"id":key,"title":title,"advice":advice} for key,pattern,title,advice in COMPILED if pattern.search(normal)]
    if LINK.search(normal):
        findings.append({"id":"link","title":"Web link mentioned","advice":"Do not follow links from unexpected messages. Open the organization's official website yourself."})
    return {"status":"review" if findings else "inconclusive","findings":findings,
            "action":"Verify the request independently before acting. If you already sent money or secrets, contact your provider through official channels." if findings else "No supported wording indicators found. Still verify the sender independently.",
            "limitation":LIMITATION}
