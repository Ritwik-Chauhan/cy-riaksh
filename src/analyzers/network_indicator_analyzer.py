"""Extract potential URL, domain, and IPv4 indicators from DEX strings only."""
import ipaddress
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from androguard.core.apk import APK
from androguard.core.dex import DEX

URL_RE = re.compile(r"""(?i)\b(?:https?|wss?|ftp)://[^\s"'<>]+""")
DOMAIN_RE = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Bare DEX tokens often look like domains (for example AbstractChannel.kt,
# Duration.days, or String.toString). Keep candidate extraction conservative:
# accept recognized public suffixes and common country-code TLDs only.
VALID_DOMAIN_SUFFIXES = set("""
com org net edu gov mil int io ai app dev co me info biz xyz online site tech
cloud store blog tv mobi name pro aero museum jobs travel cat asia coop post
art auction autos baby band bar beauty beer best bet bid bike bio black blue
boats boutique build business buzz cab cafe camera camp capital cards care cash
casino center charity chat cheap church city claims cleaning click clinic clothing
cloud codes coffee college community company computer condos construction consulting
cool country credit creditcard cruises dance date dating delivery design diamonds
direct directory discount doctor dog domains earth education email energy engineer
engineering enter entertainment equipment estate events exchange expert exposed
express fail faith family fans farm fashion finance financial fish fitness flowers
florist football forsale foundation fun fund furniture futbol gallery game games
garden gay gift gifts gives glass global gold golf graphics green gripe group guide
guru health healthcare help hiphop hockey holdings holiday homes horse hospital host
hosting house howing immo immobilien industries ink institute insurance insure international
investments ип irish jewelry jpn kaufen kids kitchen kiwi land law lawyer lease legal
life lighting limited limo link live loan loans lol love ltd luxury maison management
market marketing markets media memorial men menu moda moe money mortgage movie
museum music navne network new news ninja observer office one ong onl online
ooo open organic partners parts party pet pharmacy photo photography photos pics
pictures pink pizza place plumbing plus poker press productions properties property
protection pub racing realestate realtor recipes red rehab reisen rentals repair report
rest restaurant review reviews rip rocks room run sale salon school science services
sex sexy shoes shop shopping show singles site ski soccer social software solar solutions
space storage store stream studio study style supplies supply support surf surgery
systems tax taxi team theater theatre tickets tips tires today tools top tours town toys
trade trading training travel university uno vacations ventures vet video villas vision
vodka vote voting voyage watch web website wedding wiki win wine work works world
wtf xxx xyz yoga zone
""".split())
VALID_DOMAIN_SUFFIXES.update("""
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo
br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk
dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq
gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh
ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm
mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf
pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm
sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us
uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
""".split())


def _valid_ip(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def _valid_domain_candidate(value):
    labels = value.rstrip(".").lower().split(".")
    return len(labels) >= 2 and labels[-1] in VALID_DOMAIN_SUFFIXES


def _trim_url(value):
    return value.rstrip(".,;:!?)]}")


def _safe_url(value):
    try:
        parts = urlsplit(value)
        hostname = parts.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = "[" + hostname + "]"
        netloc = hostname + (f":{parts.port}" if parts.port else "")
        sensitive = re.compile(r"(?i)(token|key|secret|password|passwd|auth|signature|credential)")
        query = urlencode([
            (key, "[REDACTED]" if sensitive.search(key) else val)
            for key, val in parse_qsl(parts.query, keep_blank_values=True)
        ])
        return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    except (ValueError, TypeError):
        return "[URL REDACTED]"


def _safe_context(value):
    value = URL_RE.sub(lambda match: _safe_url(_trim_url(match.group())), value)
    value = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[REDACTED]", value)
    value = re.sub(r"""(?i)((?:token|secret|password|api[_-]?key)\s*[:=]\s*)["']?[^\s,;"']+""", r"\1[REDACTED]", value)
    return value[:240]


def analyze_network_indicators(file_path):
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK not found: {path}")
    if path.suffix.lower() != ".apk":
        raise ValueError("Input file must have a .apk extension.")
    apk = APK(str(path))
    dex_blobs = list(apk.get_all_dex())
    occurrences = defaultdict(list)
    counts = defaultdict(int)
    seen_occurrences = set()
    scanned = 0
    errors = []

    def add_occurrence(kind, value, source, string_index, start, end, evidence):
        normalized = value.lower().rstrip(".")
        identity = (kind, normalized, source, string_index, start, end)
        if identity in seen_occurrences:
            return
        seen_occurrences.add(identity)
        key = (kind, normalized)
        counts[key] += 1
        if len(occurrences[key]) < 25:
            occurrences[key].append({
                "source_file": source,
                "string_index": string_index,
                "offset": start,
                "evidence": _safe_context(evidence),
            })

    for dex_index, blob in enumerate(dex_blobs):
        try:
            strings = DEX(blob).get_strings()
        except Exception as exc:
            errors.append(f"classes{dex_index + 1}.dex: {type(exc).__name__}")
            continue
        source = "classes.dex" if dex_index == 0 else f"classes{dex_index + 1}.dex"
        for string_index, string in enumerate(strings):
            if not isinstance(string, str) or not string:
                continue
            scanned += 1
            for match in URL_RE.finditer(string):
                raw_url = _trim_url(match.group())
                value = _safe_url(raw_url)
                add_occurrence("URL", value, source, string_index, match.start(), match.end(), string)
                try:
                    host = urlsplit(raw_url).hostname
                except ValueError:
                    host = None
                if host:
                    host = host.strip("[]").lower().rstrip(".")
                    host_start = string.lower().find(host, match.start(), match.end())
                    host_end = host_start + len(host) if host_start >= 0 else host_start
                    if _valid_ip(host):
                        add_occurrence("IPV4", host, source, string_index, host_start, host_end, string)
                    elif "." in host:
                        add_occurrence("DOMAIN", host, source, string_index, host_start, host_end, string)
            for match in IP_RE.finditer(string):
                value = match.group()
                if not _valid_ip(value):
                    continue
                add_occurrence("IPV4", value, source, string_index, match.start(), match.end(), string)
            for match in DOMAIN_RE.finditer(string):
                value = match.group().lower().rstrip(".")
                if not _valid_domain_candidate(value):
                    continue
                add_occurrence("DOMAIN", value, source, string_index, match.start(), match.end(), string)

    findings = []
    for (kind, normalized), count in sorted(counts.items()):
        findings.append({
            "type": kind,
            "value": normalized,
            "normalized_value": normalized,
            "occurrence_count": count,
            "source_contexts": occurrences[(kind, normalized)],
            "confidence": "CANDIDATE",
            "malicious": "NOT_DETERMINED",
        })
    type_counts = defaultdict(int)
    for finding in findings:
        type_counts[finding["type"]] += 1
    return {
        "file_name": path.name,
        "status": "COMPLETED_WITH_WARNINGS" if errors else "COMPLETED",
        "analysis_scope": {"source": "DEX printable strings only", "dex_files_found": len(dex_blobs), "strings_scanned": scanned, "runtime_analysis_performed": False},
        "strings_scanned": scanned,
        "findings_count": len(findings),
        "occurrence_count": sum(counts.values()),
        "summary": {"unique_indicators": len(findings), "counts_by_type": dict(type_counts)},
        "findings": findings,
        "errors": errors,
        "limitations": [
            "Only strings returned from DEX files are inspected; resources and native libraries are not covered here.",
            "A candidate URL, domain, or IP does not establish runtime communication or command-and-control behavior.",
            "The APK is not executed and no endpoints are contacted.",
        ],
        "malware_verdict": "NOT_DETERMINED",
    }
