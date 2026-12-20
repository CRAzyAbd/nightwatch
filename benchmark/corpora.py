"""Read two public research archives locally. Never issue a request from a trace."""
import gzip
import hashlib
from pathlib import Path
import random
import re

FILES = {
    "normalTrafficTest.txt": "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089",
    "anomalousTrafficTest.txt": "12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046",
    "normalTrafficTraining.txt": "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63",
    "aug.gz": "14995aed0ba4558ab832613ebea9a3ef2d87cb4297fc67f5694e0032bbb6b788",
}


def verified(folder: Path, name: str):
    path = folder / name
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != FILES[name]:
            raise ValueError(f"Unexpected file contents: {name}")
    return path


def csic(path):
    source = path.read_bytes().replace(b"\r\n", b"\n").decode("latin1")
    for block in re.split(r"(?m)^(?=(?:GET|POST|PUT) http://)", source):
        if not block:
            continue
        first, _, rest = block.partition("\n")
        method, absolute = first.removesuffix(" HTTP/1.1").split(" ", 1)
        header_lines, _, body = rest.partition("\n\n")
        headers = {}
        for line in header_lines.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                headers[key] = value.strip()
        yield {"method": method, "url": "/" + absolute.removeprefix("http://").partition("/")[2],
               "headers": headers, "body": body.rstrip("\n")}


def nasa(path, count):
    # Uniform reservoir sampling over parseable request lines. Discard hosts and queries.
    rng = random.Random(82)
    items = []
    seen = 0
    with gzip.open(path, "rb") as f:
        for line in f:
            match = re.search(rb'"(GET|HEAD|POST) (/[^ "]+|/)(?: HTTP/[\d.]+)?"', line)
            if match:
                seen += 1
                index = rng.randrange(seen) if seen > count else seen - 1
                if index >= count:
                    continue
                row = {"method": match[1].decode(), "url": match[2].split(b"?")[0].decode("latin1")}
                if seen <= count:
                    items.append(row)
                else:
                    items[index] = row
    if len(items) != count:
        raise ValueError("Not enough parseable records")
    return items
