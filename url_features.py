import re, math, ipaddress
from urllib.parse import urlparse, unquote

FEATURE_NAMES = [
    "url_length","hostname_length","path_length","query_length","count_dots","count_hyphens",
    "count_underscores","count_slashes","count_questionmarks","count_equal","count_at",
    "count_ampersand","count_percent","count_digits","count_letters","digit_ratio",
    "special_char_ratio","has_ip_address","has_https","has_http_token","count_subdomains",
    "has_suspicious_words","has_shortener","has_port","has_fragment","has_query",
    "hostname_has_hyphen","path_depth","longest_token_length","entropy",
    "tld_length","hostname_digit_ratio","has_punycode","has_double_slash_path"
]
SUSPICIOUS = {"login","verify","update","secure","account","banking","confirm","password","signin","wallet","free","bonus","gift","support","webscr"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","ow.ly","buff.ly","cutt.ly","rebrand.ly"}

def entropy(s):
    if not s: return 0.0
    from collections import Counter
    n=len(s)
    return -sum((c/n)*math.log2(c/n) for c in Counter(s).values())

def extract_features(value):
    value = str(value).strip()
    candidate = value if "://" in value else "http://" + value
    p = urlparse(candidate)
    host = (p.hostname or "").lower()
    path = unquote(p.path or "")
    query = p.query or ""
    chars = len(value)
    digits = sum(c.isdigit() for c in value)
    letters = sum(c.isalpha() for c in value)
    specials = sum(not c.isalnum() for c in value)
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except Exception:
        has_ip = 0
    tokens = re.findall(r"[a-zA-Z]+", value.lower())
    suspicious = int(any(w in SUSPICIOUS for w in tokens))
    try:
        port = int(p.port is not None)
    except ValueError:
        port = 1
    labels = host.split(".") if host else []
    values = [
        chars, len(host), len(path), len(query), value.count("."), value.count("-"),
        value.count("_"), value.count("/"), value.count("?"), value.count("="),
        value.count("@"), value.count("&"), value.count("%"), digits, letters,
        digits/max(chars,1), specials/max(chars,1), has_ip, int(p.scheme.lower()=="https"),
        int("http" in host), max(len(labels)-2,0), suspicious,
        int(host in SHORTENERS), port, int(bool(p.fragment)), int(bool(query)),
        int("-" in host), len([x for x in path.split("/") if x]), max([len(t) for t in tokens] or [0]),
        entropy(value), len(labels[-1]) if labels else 0,
        sum(c.isdigit() for c in host)/max(len(host),1), int("xn--" in host),
        int("//" in path)
    ]
    return [float(x) for x in values]
