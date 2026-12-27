import argparse
import json
import re
from pathlib import Path

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")


def defang_value(val: str) -> str:
    val = re.sub(r"^https?://", lambda m: m.group(0).replace("http", "hxxp"), val)
    return val.replace(".", "[.]")


def extract_iocs(text: str, defang: bool = True) -> dict:
    urls = sorted(set(URL_RE.findall(text)))
    ips = sorted(
        set(
            ip
            for ip in IPV4_RE.findall(text)
            if all(0 <= int(part) <= 255 for part in ip.split("."))
        )
    )
    hashes = sorted(set(h.lower() for h in HASH_RE.findall(text)))

    url_hosts = {u.split("/")[2].split(":")[0].lower() for u in urls if len(u.split("/")) > 2}
    domains = sorted(
        set(
            d.lower()
            for d in DOMAIN_RE.findall(text)
            if d.lower() not in url_hosts and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", d)
        )
    )

    fmt = defang_value if defang else (lambda x: x)
    return {
        "ipv4": [fmt(x) for x in ips],
        "domains": [fmt(x) for x in domains],
        "urls": [fmt(x) for x in urls],
        "hashes": hashes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract IOCs from text or log files.")
    parser.add_argument("input_file", help="Path to input log or report file")
    parser.add_argument("--raw", action="store_true", help="Do not defang output IOCs")
    args = parser.parse_args()

    content = Path(args.input_file).read_text(encoding="utf-8", errors="ignore")
    result = extract_iocs(content, defang=not args.raw)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
