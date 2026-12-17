"""Popular-site data from the Tranco list (downloaded by update_lists.py)."""
import csv
import os
import string

import tldextract

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tranco.csv")

POPULAR_RANK = 100_000  # a site inside this rank counts as "popular"
BRAND_RANK = 3_000      # names this popular are treated as brands worth imitating

# These two extractors differ on purpose. The private-aware one treats endings
# such as blogspot.com and github.io as public suffixes, so attacker.blogspot.com
# is NOT mistaken for the popular site blogspot.com.
_private = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
_plain = tldextract.TLDExtract(suffix_list_urls=())

RANKS = {}            # "google.com" -> 1
KNOWN_LABELS = set()  # "google": a name that belongs to a real, popular site
BRAND_LABELS = set()  # names of the top sites that are 6+ letters long

DIGITS = str.maketrans("013", "ole")  # 0->o, 1->l, 3->e
_ALPHABET = string.ascii_lowercase + string.digits


def load(path=DATA_FILE):
    """Read the Tranco file. A missing file is fine: popularity checks switch off."""
    RANKS.clear()
    KNOWN_LABELS.clear()
    BRAND_LABELS.clear()
    if not os.path.exists(path):
        return 0
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.reader(handle):
            try:
                rank, domain = int(row[0]), row[1].strip().lower()
            except (ValueError, IndexError):
                continue
            if rank > POPULAR_RANK:
                break
            RANKS[domain] = rank
            label = _plain(domain).domain
            if label:
                KNOWN_LABELS.add(label)
                if rank <= BRAND_RANK and len(label) >= 6:
                    BRAND_LABELS.add(label)
    return len(RANKS)


def rank_of(host):
    """Return the Tranco rank of the host's registered domain, or None."""
    parts = _private(host)
    if parts.domain and parts.suffix:
        return RANKS.get(f"{parts.domain}.{parts.suffix}")
    return RANKS.get(host)


def edits1(word):
    """Every string that is one typo away from `word`."""
    splits = [(word[:i], word[i:]) for i in range(len(word) + 1)]
    deletes = {a + b[1:] for a, b in splits if b}
    swaps = {a + b[1] + b[0] + b[2:] for a, b in splits if len(b) > 1}
    replaces = {a + c + b[1:] for a, b in splits if b for c in _ALPHABET}
    inserts = {a + c + b for a, b in splits for c in _ALPHABET}
    return (deletes | swaps | replaces | inserts) - {word}


def imitated_site(token):
    """Return the popular site name that `token` imitates, or None."""
    if len(token) < 6 or token in KNOWN_LABELS or not BRAND_LABELS:
        return None
    plain = token.translate(DIGITS)                          # faceb00k -> facebook
    glyph = plain.replace("rn", "m").replace("vv", "w")      # instagrarn -> instagram
    for variant in {plain, glyph}:
        if variant != token and variant in BRAND_LABELS:
            return variant
    for variant in {plain, glyph}:
        for candidate in edits1(variant):                    # facebok -> facebook
            if candidate in BRAND_LABELS and candidate[0] == variant[0]:
                return candidate
    return None


load()