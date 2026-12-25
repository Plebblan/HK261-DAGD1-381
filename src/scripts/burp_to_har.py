"""Convert Burp HTTP history XML to HAR 1.2. Output contains unredacted traffic."""

import argparse
import base64
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from email.parser import Parser
from http.cookies import CookieError, SimpleCookie
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


def pairs(items):
    return [{"name": name, "value": value} for name, value in items]


def cookies(headers, field):
    result = []
    for value in headers.get_all(field, []):
        parsed = SimpleCookie()
        try:
            parsed.load(value)
        except CookieError:
            continue  # The original header is retained even if parsing fails.
        result.extend(pairs((key, item.value) for key, item in parsed.items()))
    return result


def read_headers(stream):
    """Read the header block, leaving the stream at the first body byte."""
    lines = []
    while (line := stream.readline()).strip(b"\r\n"):
        lines.append(line)
    return Parser().parsestr(b"".join(lines).decode("latin-1"), headersonly=True)


def message(item, kind):
    node = item.find(kind)
    raw = (node.text or "").encode() if node is not None else b""
    if node is not None and node.get("base64") == "true":
        raw = base64.b64decode(b"".join(raw.split()), validate=True)

    stream = BytesIO(raw)
    line = stream.readline().decode("latin-1").rstrip("\r\n")
    headers = read_headers(stream)
    size = stream.tell()
    body = stream.read()
    record = {
        "headers": pairs(headers.items()),
        "cookies": cookies(headers, "Cookie" if kind == "request" else "Set-Cookie"),
        "headersSize": size,
        "bodySize": len(body),
    }
    content = {"mimeType": headers.get("Content-Type", "application/octet-stream")}
    try:
        content["text"] = body.decode(headers.get_content_charset() or "utf-8")
    except (UnicodeError, LookupError):
        content.update(text=base64.b64encode(body).decode("ascii"), encoding="base64")

    if kind == "request":
        method, _, version = line.split()
        url = item.findtext("url")
        if not url:
            raise ValueError("missing URL")
        record.update(method=method, url=url, httpVersion=version,
                      queryString=pairs(parse_qsl(urlsplit(url).query, keep_blank_values=True)))
        if body:
            record["postData"] = content
    else:
        # Burp can export a request for which no response arrived.
        version, _, rest = line.partition(" ")
        status, _, reason = rest.partition(" ")
        record.update(httpVersion=version, status=int(status) if line else 0,
                      statusText=reason, redirectURL=headers.get("Location", ""),
                      content={**content, "size": len(body)})
    return record


def convert(source: Path, output: Path) -> int:
    root = ET.parse(source).getroot()
    if root.tag != "items":
        raise ValueError("expected a Burp <items> export")
    entries = []
    for index, item in enumerate(root.findall("item"), 1):
        try:
            timestamp = item.findtext("time", "").replace("GMT ", "+0000 ").replace("UTC ", "+0000 ")
            timestamp = timestamp.replace("GMT", "").replace("UTC", "")
            started = datetime.strptime(timestamp, "%a %b %d %H:%M:%S %z %Y")
            entries.append({
                "startedDateTime": started.isoformat(),
                "request": message(item, "request"),
                "response": message(item, "response"),
                "cache": {},
                # Burp history XML doesn't include per-phase durations.
                "time": 0,
                "timings": {"send": 0, "wait": 0, "receive": 0},
            })
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"item {index}: {exc}") from exc

    log = {
        "version": "1.2",
        "creator": {"name": "burp_to_har", "version": "1.0"},
        "entries": entries,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump({"log": log}, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Burp HTTP history XML")
    parser.add_argument("-o", "--output", type=Path, help="new HAR path (default: input with .har suffix)")
    args = parser.parse_args()
    output = args.output or args.source.with_suffix(".har")
    try:
        count = convert(args.source, output)
    except (ET.ParseError, OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Wrote {count} entries to {output}")


if __name__ == "__main__":
    main()
