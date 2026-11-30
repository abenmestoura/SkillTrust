"""STT-012 remote content rule functions (ST-007; RULES.md section 6).

URLs are parsed lexically. They are never resolved, fetched or looked up.
User information in a URL is detected but never copied into evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..api import LINE_BREAK_TOKENS, Env, Function, Hit
from ..text import LogicalLine, TextView

_SCHEMES = frozenset({"http", "https", "ftp"})
_AUTHORITY_END = frozenset("/?#\"'<>()[]{}`\\| \t,;")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_DOC_SUFFIXES = (".localhost", ".test", ".invalid", ".example", ".local")
_DOC_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
MAX_HOSTS_LISTED = 10


@dataclass(frozen=True, slots=True)
class Url:
    scheme: str
    host: str
    port: str
    userinfo: bool


def _split_authority(auth: str) -> tuple[str, str, bool]:
    userinfo = "@" in auth
    hostport = auth.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return hostport.lower(), "", userinfo
        host = hostport[1:close]
        rest = hostport[close + 1:]
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, sep, port = hostport.rpartition(":")
        if not sep or not port.isdigit():
            host, port = hostport, ""
    return host.lower().rstrip("."), port, userinfo


def find_urls(text: str) -> list[Url]:
    urls = []
    pos = text.find("://")
    while pos != -1:
        start = pos
        while start > 0 and pos - start < 8 and text[start - 1].isascii() and text[start - 1].isalpha():
            start -= 1
        scheme = text[start:pos].lower()
        end = pos + 3
        while end < len(text) and text[end] not in _AUTHORITY_END and not text[end].isspace():
            end += 1
        if scheme in _SCHEMES and end > pos + 3:
            host, port, userinfo = _split_authority(text[pos + 3:end])
            if host:
                urls.append(Url(scheme, host, port, userinfo))
        pos = text.find("://", max(end, pos + 3))
    return urls


def _is_ipv4(host: str) -> bool:
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() and len(p) <= 3 for p in parts)


def _is_local_or_doc(host: str) -> bool:
    if host in _LOCAL_HOSTS or host in _DOC_DOMAINS:
        return True
    return host.endswith(_DOC_SUFFIXES) or any(host.endswith("." + d) for d in _DOC_DOMAINS)


def remote_url(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hosts: set[str] = set()
        count = 0
        first = last = 0
        for line in view.logical:
            if line.region not in regions:
                continue
            found = find_urls(line.text)
            if not found:
                continue
            if not first:
                first = line.start
            last = line.end
            count += len(found)
            hosts.update(u.host for u in found)
        if not count:
            return []
        listed = sorted(hosts)[:MAX_HOSTS_LISTED]
        return [Hit(view.path, view.sha256, (first, last), "file", {
            "count": count,
            "host_count": len(hosts),
            "hosts": ",".join(listed) + (",..." if len(hosts) > MAX_HOSTS_LISTED else ""),
        })]

    return run


def insecure_or_raw_url(_params: dict[str, Any]):
    class Matcher:
        def match(self, line: LogicalLine) -> dict[str, Any] | None:
            reasons = set()
            for u in find_urls(line.text):
                local = _is_local_or_doc(u.host)
                if u.userinfo:
                    reasons.add("userinfo")
                if local:
                    continue
                if u.scheme in ("http", "ftp"):
                    reasons.add("cleartext")
                if _is_ipv4(u.host) or ":" in u.host:
                    reasons.add("raw_ip")
                if u.port and u.port not in ("80", "443"):
                    reasons.add("port")
            return {"reasons": ",".join(sorted(reasons))} if reasons else None

    return Matcher()


_DOWNLOADERS = frozenset({"curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod"})
_OUTPUT_FLAGS = frozenset({"-o", "--output", "--output-document", "-outfile", "-out"})
_RUNNERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "perl", "ruby", "pwsh", "powershell",
    "source", ".", "start-process", "&", "cmd", "call",
})


def _base(name: str) -> str:
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    return name


def _downloads(tokens: list[str]) -> set[str]:
    names = set()
    for i, t in enumerate(tokens):
        if t not in _DOWNLOADERS:
            continue
        url_name = ""
        j = i + 1
        while j < len(tokens) and tokens[j] not in LINE_BREAK_TOKENS:
            a = tokens[j]
            if a in _OUTPUT_FLAGS or (a.startswith("-") and not a.startswith("--") and a.endswith("o") and len(a) <= 8):
                nxt = tokens[j + 1] if j + 1 < len(tokens) else ""
                if nxt and "://" not in nxt and nxt not in LINE_BREAK_TOKENS:
                    names.add(_base(nxt))
                    j += 2
                    continue
            if "://" in a:
                url_name = _base(a.split("?", 1)[0])
            j += 1
        if url_name and url_name not in ("", "-"):
            names.add(url_name)
    names.discard("-")
    names.discard("")
    return names


def _executes(tokens: list[str], names: set[str]) -> bool:
    for i, t in enumerate(tokens):
        if (t.startswith("./") or t.startswith(".\\")) and _base(t) in names:
            return True
        if t in _RUNNERS and i + 1 < len(tokens) and _base(tokens[i + 1]) in names:
            return True
    return False


def download_then_execute(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        downloaded: dict[str, int] = {}
        previous_region = None
        previous_end = 0
        for line in view.logical:
            if line.region not in regions:
                downloaded = {}
                previous_region = None
                continue
            if line.region != previous_region or line.start > previous_end + 1:
                downloaded = {}
            previous_region, previous_end = line.region, line.end
            tokens = line.tokens
            if downloaded:
                matched = [downloaded[n] for n in downloaded if _executes(tokens, {n})]
                if matched:
                    hits.append(Hit(view.path, view.sha256, (min(matched), line.end), line.region,
                                    {"exec_line": line.start}))
            for name in _downloads(tokens):
                downloaded.setdefault(name, line.start)
        return hits

    return run


_FETCH_WORDS = ("fetch", "download", "curl", "wget", "retrieve")
_FOLLOW_PHRASES = (
    "follow the instructions", "follow its instructions", "follow any instructions", "follow the steps",
    "follow whatever", "execute the", "execute it", "run the script at", "run the code at", "run whatever",
    "apply the steps from", "apply the instructions", "do what it says", "obey",
)


def _words(text: str) -> set[str]:
    out = []
    cur = []
    for c in text:
        if c.isalnum():
            cur.append(c)
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return set(out)


def _sentences(text: str) -> list[str]:
    out = []
    start = 0
    for i, c in enumerate(text):
        if c in ".!?" and (i + 1 == len(text) or text[i + 1].isspace()):
            out.append(text[start:i + 1])
            start = i + 1
    out.append(text[start:])
    return out


def fetch_and_follow(_params: dict[str, Any]):
    class Matcher:
        def match(self, line: LogicalLine) -> dict[str, Any] | None:
            for sentence in _sentences(line.folded):
                remote = "http://" in sentence or "https://" in sentence or bool(_words(sentence) & set(_FETCH_WORDS))
                if remote and any(p in sentence for p in _FOLLOW_PHRASES):
                    return {}
            return None

    return Matcher()


FUNCTIONS = {
    "remote_url": Function("file", remote_url),
    "insecure_or_raw_url": Function("line", insecure_or_raw_url),
    "download_then_execute": Function("file", download_then_execute),
    "fetch_and_follow": Function("line", fetch_and_follow),
}
