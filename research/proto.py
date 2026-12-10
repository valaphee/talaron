import re
import sys

from google.protobuf import (
    descriptor_pb2 as pb,
)
from google.protobuf.message import DecodeError


def varint(pos):
    value = 0

    for shift in range(0, 70, 7):
        byte = data[pos]
        pos += 1

        if shift == 63 and byte > 1:
            break

        value |= (byte & 127) << shift

        if byte < 128:
            return value, pos

    raise ValueError


data = Path(sys.argv[1]).read_bytes()
root = Path(sys.argv[2] if len(sys.argv) == 3 else "proto").resolve()

files = {}

for match in re.finditer(b"\x0a", data):
    begin = match.start()

    try:
        length, pos = varint(begin + 1)

        if not 6 <= length <= 4096:
            continue

        if not data[pos : pos + length].endswith(b".proto"):
            continue
    except (ValueError, IndexError):
        continue

    pos = begin
    ends = []
    limit = min(len(data), begin + 16 * 1024 * 1024)

    while pos < limit:
        try:
            tag, end = varint(pos)
            number, wire = tag >> 3, tag & 7

            if not number or (number == 1 and pos != begin):
                break

            if wire not in (0, 2):
                break

            value, end = varint(end)

            if wire == 2:
                end += value

            if end > limit:
                break
        except (ValueError, IndexError):
            break

        ends.append(end)
        pos = end

    for end in reversed(ends):
        try:
            file = pb.FileDescriptorProto.FromString(data[begin:end])
        except DecodeError:
            continue

        if any(
            index < 0 or index >= len(file.dependency)
            for index in (*file.public_dependency, *file.weak_dependency)
        ):
            continue

        files.setdefault(file.name, file)
        break

root.mkdir(parents=True, exist_ok=True)

(root / "descriptors.pb").write_bytes(
    pb.FileDescriptorSet(file=files.values()).SerializeToString()
)
