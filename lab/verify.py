"""Independent byte and bencode oracle. No access to the profile database."""
import hashlib
import os
import tempfile
import pathlib
import sys


def blocks(size):
    for i in range((size + 4095) // 4096):
        word = hashlib.sha256(b"VE-FIXTURE-1" + i.to_bytes(8, "little")).digest()
        yield (word * 128)[:size - 4096 * i]


def reader(path):
    if os.name != "nt":
        return path.open("rb")
    # A name can become visible before the engine closes its DELETE-capable
    # rename handle. Permit that existing handle while requesting read only.
    import ctypes
    from ctypes import wintypes
    import msvcrt
    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80000000, 1 | 2 | 4, None, 3, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb")


def check_file(path, length, start=0):
    with reader(path) as stream:
        for i, block in enumerate(blocks(start + length)):
            if i * 4096 >= start and stream.read(len(block)) != block:
                raise ValueError(f"mismatch at block {i}")
        if stream.read(1):
            raise ValueError("unexpected suffix")


def bencode(obj):
    if isinstance(obj, bytes):
        return str(len(obj)).encode() + b":" + obj
    if isinstance(obj, int):
        return b"i%de" % obj
    if isinstance(obj, list):
        return b"l" + b"".join(map(bencode, obj)) + b"e"
    return b"d" + b"".join(bencode(k) + bencode(obj[k]) for k in sorted(obj)) + b"e"


def info(private):
    data = b"".join(blocks(524288))
    pieces = b"".join(hashlib.sha1(data[i:i+262144]).digest() for i in (0, 262144))
    if pieces.hex() != "646ca44d34a725ddb9a3373fe63026b67ddeb192de4f81667717be4923fac45bf7f8540b051a3541":
        raise ValueError("pieces")
    meta = {b"files": [{b"path": [name], b"length": size} for name, size in
                       zip([b"a.bin", b"b.bin", b"c.bin"], [196608, 131072, 196608])],
            b"piece length": 262144, b"pieces": pieces, b"name": b"ve-set"}
    if private:
        meta[b"private"] = 1
    return bencode(meta)


def references():
    for length, expected in [
        (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (4097, "7ca5af2387ca92dc5d199d392bab61ba1e7f6e92e1fa1f3648677e58245951a8"),
        (25165824, "836a300e0e3d4da45a08fe3a04669dafc33b95ff60842571ee9ef2ee44e689e5")]:
        actual = hashlib.sha256(b"".join(blocks(length))).hexdigest()
        if actual != expected:
            raise ValueError("F")
        print(length, actual)
    with tempfile.TemporaryDirectory() as work:
        path = pathlib.Path(work) / "control"
        path.write_bytes(b"".join(blocks(4097)))
        check_file(path, 4097)
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path.write_bytes(data)
        try:
            check_file(path, 4097)
        except ValueError:
            pass
        else:
            raise ValueError("one-byte corruption went undetected")
    for private, expected in [(False, "54a9eaba5a4629f029a91d67e6fdadce7ee3f3e5"),
                              (True, "66177ea404489956aea8e96a580a6f9d5223b44a")]:
        if hashlib.sha1(info(private)).hexdigest() != expected:
            raise ValueError("V1")
        print("V1", private, expected)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        references()
    else:
        check_file(pathlib.Path(sys.argv[1]), int(sys.argv[2]))
