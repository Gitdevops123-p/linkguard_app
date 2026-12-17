"""RDAP, certificate and rule checks, plus scoring."""
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from difflib import SequenceMatcher

import requests
import tldextract
from cryptography import x509
from cryptography.x509.oid import NameOID

from lists import DIGITS, imitated_site, rank_of
from reputation import safe_browsing
from safety import DomainNotFound, parse_link, safe_ip

# Use the suffix list bundled with tldextract (no download at runtime).
extract = tldextract.TLDExtract(suffix_list_urls=())

RISKY_ENDINGS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "mov", "click", "icu"}
KEYWORDS = ["login", "verify", "secure", "update", "account", "banking", "password", "wallet"]
BRANDS = ["google", "paypal", "amazon", "microsoft", "apple", "facebook",
          "instagram", "netflix", "flipkart", "paytm", "hdfcbank", "icicibank"]


def days_since(moment):
    return (datetime.now(timezone.utc) - moment).days


def parse_date(value):
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def rdap_lookup(domain):
    """Return domain age and days to expiry. None means unknown."""
    info = {"age_days": None, "expires_in_days": None}
    try:
        reply = requests.get(f"https://rdap.org/domain/{domain}", timeout=6)
        reply.raise_for_status()
        for event in reply.json().get("events", []):
            if event.get("eventAction") == "registration":
                info["age_days"] = days_since(parse_date(event["eventDate"]))
            elif event.get("eventAction") == "expiration":
                info["expires_in_days"] = -days_since(parse_date(event["eventDate"]))
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        pass
    return info


def handshake(ip, host, context):
    with socket.create_connection((ip, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def certificate_info(ip, host):
    """Return certificate age, issuer and whether it is trusted."""
    info = {"reachable": False, "trusted": None, "age_days": None, "issuer": None}
    try:
        try:
            der = handshake(ip, host, ssl.create_default_context())
            info["trusted"] = True
        except ssl.SSLCertVerificationError:
            # Read the bad certificate anyway. No data is sent over this connection.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            der = handshake(ip, host, context)
            info["trusted"] = False
        info["reachable"] = True
        cert = x509.load_der_x509_certificate(der)
        info["age_days"] = days_since(cert.not_valid_before_utc)
        names = (cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                 or cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME))
        info["issuer"] = names[0].value if names else None
    except (OSError, ValueError):
        pass
    return info


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def lookalike(host, label):
    """Return (reason, points) if the host seems to imitate a well-known brand."""
    if label in BRANDS:
        return None
    tokens = host.replace("-", ".").split(".")
    for token in tokens:  # 1) brands you listed by hand
        plain = token.translate(DIGITS)
        for brand in BRANDS:
            if token == brand:
                return f"Uses the name '{brand}' on a different domain", 35
            if plain == brand or (len(token) >= 5 and SequenceMatcher(None, token, brand).ratio() >= 0.85):
                return f"'{token}' looks like '{brand}'", 35
    for token in tokens:  # 2) typos of popular sites from the Tranco list
        popular = imitated_site(token)
        if popular:
            return f"'{token}' looks like the popular site '{popular}'", 25
    return None


def rule_checks(host, parts, label, ending, popular=False):
    flags = []
    if is_ip(host):
        flags.append(("Uses an IP address instead of a domain name", 30))
    else:
        imitation = None if popular else lookalike(host, label)
        if imitation:
            flags.append(imitation)
        if ending.split(".")[-1] in RISKY_ENDINGS:
            flags.append((f"Domain ending .{ending} is often abused", 15))
        if "xn--" in host:
            flags.append(("Uses special characters that can imitate other letters", 25))
        if len(extract(host).subdomain.split(".")) >= 3:
            flags.append(("Unusually many subdomains", 10))
    if "@" in parts.netloc:
        flags.append(("Link contains '@', which can hide the real destination", 20))
    text = (host + parts.path).lower()
    found = [word for word in KEYWORDS if word in text]
    if found:
        flags.append(("Suspicious words: " + ", ".join(found), min(10 * len(found), 20)))
    return flags


def age_flags(domain, cert, resolves):
    flags = []
    age, expiry = domain["age_days"], domain["expires_in_days"]
    if age is not None and age < 30:
        flags.append(("Domain was registered less than 30 days ago", 35))
    elif age is not None and age < 180:
        flags.append(("Domain was registered less than 6 months ago", 20))
    if expiry is not None and expiry < 30:
        flags.append(("Domain expires within 30 days", 10))
    if not resolves:
        flags.append(("Domain does not resolve: it may be fake, new or taken down", 15))
    elif not cert["reachable"]:
        flags.append(("No working HTTPS connection", 20))
    elif not cert["trusted"]:
        flags.append(("Certificate is not trusted", 40))
    elif cert["age_days"] is not None and cert["age_days"] < 7:
        flags.append(("Certificate was issued less than 7 days ago", 10))
    return flags


def level_for(score):
    return "High" if score >= 60 else "Medium" if score >= 30 else "Low"


def urls_to_check(host, parts):
    """The addresses sent to the reputation service: the site itself and the full link."""
    urls = [f"{parts.scheme}://{host}/"]
    full = parts.geturl()
    if full.rstrip("/") != urls[0].rstrip("/") and len(full) <= 2048:
        urls.append(full)
    return urls


def assess(text):
    host, parts = parse_link(text)
    try:
        ip = safe_ip(host)  # must pass before any connection is made
    except DomainNotFound:
        ip = None  # not live, but the name itself can still be judged
    name = extract(host)
    registered = f"{name.domain}.{name.suffix}" if name.domain and name.suffix else None
    rank = rank_of(host)

    empty_cert = {"reachable": False, "trusted": None, "age_days": None, "issuer": None}
    domain = rdap_lookup(registered) if registered else {"age_days": None, "expires_in_days": None}
    cert = certificate_info(ip, host) if ip else empty_cert
    flags = (rule_checks(host, parts, name.domain, name.suffix, rank is not None)
             + age_flags(domain, cert, ip is not None))

    status, kind = safe_browsing(urls_to_check(host, parts))
    if status == "listed":
        flags.append((f"Google Safe Browsing lists this link as {kind}", 70))
    elif status == "clear":
        flags.append(("Not listed by Google Safe Browsing (this does not prove it is safe)", 0))
    if rank is not None:
        flags.append((f"Popular site: ranked #{rank:,} in the Tranco top list", 0))

    flags.sort(key=lambda flag: -flag[1])  # biggest reasons first
    score = min(sum(points for _, points in flags), 100)

    return {
        "host": host,
        "score": score,
        "level": level_for(score),
        "resolves": ip is not None,
        "domain_age_days": domain["age_days"],
        "cert_age_days": cert["age_days"],
        "cert_issuer": cert["issuer"],
        "cert_trusted": cert["trusted"],
        "ending": name.suffix or None,
        "ending_risky": bool(name.suffix) and name.suffix.split(".")[-1] in RISKY_ENDINGS,
        "popular_rank": rank,
        "safe_browsing": status,
        "reasons": [{"text": reason, "points": points} for reason, points in flags],
    }