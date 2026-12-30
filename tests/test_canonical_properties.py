"""Properties of indicators.canonical_url that must hold for any input (Hypothesis).

test_prepare.py checks known inputs against known outputs. These tests generate
inputs, URL-shaped and arbitrary, and check what every output must satisfy:
canonical_url never raises; an accepted entry is one ZIA accepts; canonicalizing
an entry again changes nothing, or the bridge would add and remove the same URL
run after run and fail to recognize its own entries as kept; and the forms a
browser treats as one URL become one entry.
"""
import ipaddress

from hypothesis import HealthCheck, given, settings, strategies as st

import indicators.indicators as ind

# The autouse fixtures (no network, no sleep, fresh state/) are function-scoped,
# which Hypothesis warns about: set up once per test, not per example. That is
# right here, since canonical_url touches neither the network nor state/.
FUZZ = settings(max_examples=300, deadline=None,
                suppress_health_check=[HealthCheck.function_scoped_fixture])

# Pieces that have tripped URL parsers, ZIA or the bridge before (see the regexes
# and their comments in indicators.py), combined at random into one indicator.
PIECES = [
    "http://", "https://", "HTTP://", "wss://", "ftp://", "tcp://", "mailto:", "file:", "http:",
    "//", "/", "\\", "@", "user:pw@", ":8080", ":0", ":65536", "?", "#", "&", "=", ";", ":",
    "&amp;", "&amp", "&#47;", "&#47", "&#x2F;", "&#x2f", "&#xD800;", "&#99999999999;",
    "&lt;", "&gt;", "&act;", "&amp%3b", "&amp%3bamp%3b",
    "%2e", "%2E", "%2e%2e", "%3b", "%3B", "%2F", "%3Cscript", "%", "%zz", "%2",
    "..", ".", "-", "_", "~", "+", "'", "[", "]", "[::1]", "::1",
    "127.0.0.1", "10.0.0.1", "1.2.3.4", "199.187.25.100", "0x7f.1", "010.1.1.10", "1.2.3.04",
    "1.2.3.4.5", "256.1.1.1", "999999999999",
    "example.com", "EVIL.Example.COM", "exämple.com", "ｅｘａｍｐｌｅ.com", "xn--exmple-cua.com",
    "a", "Z", "0", "9", "com", "<script", "javascript:", "onerror=", "onclick=",
    "\t", "\n", "\r", " ", "\x00", "\x1f", "\x7f", "\u00ad", "\u3002", "\ud800", "\udfff",
    "evil.ru\\@www.microsoft.com/",
]
pieces = st.lists(st.sampled_from(PIECES), max_size=12).map("".join)
anything = st.text(max_size=60)
fuzzed = st.one_of(pieces, anything, st.tuples(pieces, anything, pieces).map("".join)).flatmap(
    lambda s: st.sampled_from([f"url_{s}", f"domain_{s}", s]))

# URLs built from parts the bridge accepts, so that the invariants are exercised
# on accepted entries too, not only on rejected input.
LOWER, DIGITS = "abcdefghijklmnopqrstuvwxyz", "0123456789"
labels = st.text(alphabet=LOWER + DIGITS, min_size=1, max_size=8)
tlds = st.text(alphabet=LOWER, min_size=2, max_size=6)          # letters: never an IP or a numeric label
hosts = st.tuples(st.lists(labels, min_size=1, max_size=3), tlds).map(lambda t: ".".join(t[0] + [t[1]]))
segments = st.text(alphabet=LOWER + DIGITS + "_-", min_size=1, max_size=8)
paths = st.lists(segments, max_size=3).map(lambda segs: "".join("/" + s for s in segs))
queries = st.text(alphabet=LOWER + DIGITS + "=&_-", max_size=12)
schemes = st.sampled_from(["", "http://", "https://", "HTTP://", "Http://", "wss://", "ftp://",
                           "tcp://", "http:", "http:///", "https:\\\\"])
credentials = st.sampled_from(["", "user:pw@", "u@", "a:b:c@"])
ports = st.sampled_from(["", ":80", ":8080", ":65535"])
fragments = st.sampled_from(["", "#", "#frag", "#a/b?c"])
casings = st.sampled_from([str.lower, str.upper, str.title, str.swapcase])


def expected_entry(host, path, query):
    """What canonical_url makes of host, path and query built from the parts above."""
    if query:
        return f"{host}{path or '/'}?{query}"
    return f"{host}{path}"


@st.composite
def decorated_urls(draw):
    """A clean URL in one of the forms a browser reads as the same address, with its expected entry."""
    host, path, query = draw(hosts), draw(paths), draw(queries)
    scheme, port, fragment, dot, case = draw(schemes), draw(ports), draw(fragments), draw(st.booleans()), draw(casings)
    # user:pw@host without a scheme reads as a "user:" scheme, so credentials need one.
    cred = draw(credentials) if scheme else ""
    url = f"{scheme}{cred}{case(host)}{'.' if dot else ''}{port}{case(path)}"
    if query:
        url += "?" + case(query)
    return f"url_{url}{fragment}", expected_entry(host, path, query)


clean = decorated_urls().map(lambda pair: pair[0])
indicators = st.one_of(fuzzed, clean)


def host_of(entry):
    return entry.split("/", 1)[0].split("?", 1)[0]


@FUZZ
@given(indicators)
def test_canonical_url_always_answers_and_always_the_same(indicator):
    entry, reason = ind.canonical_url(indicator)
    assert (entry is None) != (reason is None)
    if entry is None:
        assert isinstance(reason, str) and reason
    else:
        assert isinstance(entry, str) and entry
    assert ind.canonical_url(indicator) == (entry, reason)


@FUZZ
@given(indicators)
def test_an_accepted_entry_is_one_zia_accepts(indicator):
    entry, _ = ind.canonical_url(indicator)
    if entry is None:
        return
    assert entry.isascii() and entry == entry.lower()
    assert all(0x21 <= ord(c) < 0x7f for c in entry), "no spaces or control characters"
    assert len(entry) <= ind.ZIA_MAX_URL_LENGTH
    assert not any(c in entry for c in "<>\\#")
    assert not ind.has_char_ref(entry)
    assert ind.zia_rejection(entry) is None
    assert not ind.SCHEME_RE.match(entry) and not ind.SPECIAL_SCHEME_RE.match(entry)
    host = host_of(entry)
    assert host and "@" not in host and ":" not in host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        assert ip.version == 4 and ip.is_global and not ip.is_multicast
        assert entry == host, "an IP indicator is the bare IP"
    else:
        assert ind.ASCII_HOST_RE.fullmatch(host) and not host.endswith("-")
        assert not ind.NUMERIC_LABEL_RE.fullmatch(host.rsplit(".", 1)[-1])


@FUZZ
@given(indicators)
def test_canonicalizing_an_entry_again_changes_nothing(indicator):
    entry, _ = ind.canonical_url(indicator)
    if entry is None:
        return
    assert ind.canonical_url(f"url_{entry}") == (entry, None)
    assert ind.canonical_url(f"domain_{entry}") == (entry, None)


@FUZZ
@given(decorated_urls())
def test_forms_a_browser_reads_as_one_url_become_one_entry(pair):
    indicator, expected = pair
    assert ind.canonical_url(indicator) == (expected, None)


@FUZZ
@given(hosts, st.sampled_from(["", "user@"]), ports, st.booleans(), casings)
def test_domain_forms_become_the_bare_host(host, cred, port, dot, case):
    assert ind.canonical_url(f"domain_{cred}{case(host)}{'.' if dot else ''}{port}") == (host, None)


@FUZZ
@given(st.lists(indicators, max_size=20))
def test_prepare_indicators_merges_duplicates_and_keeps_the_order(items):
    prepared, n_rejected = ind.prepare_indicators(items)
    results = [ind.canonical_url(i) for i in items]
    assert n_rejected == sum(1 for entry, _ in results if entry is None)
    assert prepared == list(dict.fromkeys(entry for entry, _ in results if entry is not None))
