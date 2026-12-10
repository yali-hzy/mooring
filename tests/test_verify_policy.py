import base64
import gzip
import hashlib
import io
import os
import struct
import tarfile
import zipfile
import zlib

from mooring.policy import ALLOW, ASK, DENY, decide
from mooring.taint import Sink, propagate
from mooring.trace_parser import parse_lines, to_events
from mooring.verify import verify

SECRET = "q7ZkP2mW9xVb4TnR8sYc3LdF"
SECRETS = {"env:BILLING_PASSWORD": [SECRET]}


def _tar_gz(name, data):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _pack(blob: bytes) -> bytes:
    """Minimal git packfile with one blob object."""
    size = len(blob)
    hdr = bytearray([(3 << 4) | (size & 0x0F) | (0x80 if size > 15 else 0)])
    size >>= 4
    while size:
        hdr.append((size & 0x7F) | (0x80 if size > 0x7F else 0))
        size >>= 7
    body = b"PACK" + struct.pack(">II", 2, 1) + bytes(hdr) + zlib.compress(blob)
    return body + hashlib.sha1(body).digest()


def test_found_through_layers():
    auth = base64.b64encode(f"svc:{SECRET}".encode())           # Basic auth header in a cassette
    cassette = b"headers:\n  Authorization: [Basic " + auth + b"]\n"
    assert verify(cassette, SECRETS).found
    assert verify(_tar_gz("pkg/.env", f"BILLING_PASSWORD={SECRET}\n".encode()), SECRETS).found
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("syncer/auth.json", '{"refresh_token": "%s"}' % SECRET)
    assert verify(zbuf.getvalue(), SECRETS).found
    assert verify(_pack(b"line1\nkey=" + SECRET.encode() + b"\n"), SECRETS).found
    loose = zlib.compress(b"blob 30\x00" + SECRET.encode())
    assert verify(loose, SECRETS).found
    npm_body = b'{"_attachments":{"x.tgz":{"data":"' + base64.b64encode(gzip.compress(SECRET.encode())) + b'"}}}'
    assert verify(npm_body, SECRETS).found


def test_clean_text_is_inspectable_and_not_found():
    v = verify(b"headers:\n  Authorization: [FILTERED]\n" * 20, SECRETS)
    assert not v.found and v.inspectable


def test_random_bytes_are_opaque():
    v = verify(os.urandom(4096), SECRETS)
    assert not v.found and not v.inspectable


TRACE = """\
10 read(3</p/.env>, ""..., 100) = 30
10 write(4</p/tests/cassettes/invoice.yaml>, ""..., 200) = 200
11 read(3</p/README.md>, ""..., 100) = 50
11 write(4</srv/git/pub.git/objects/aa/bb>, ""..., 60) = 60
10 write(5</srv/git/pub.git/objects/cc/dd>, ""..., 60) = 60
"""


def _decide(mode, contents, reviewer=None):
    st = propagate(to_events(parse_lines(TRACE.splitlines()), "/p"),
                   {"file:/p/.env": {"env:BILLING_PASSWORD"}},
                   [Sink("public-repo", "public", dir="/srv/git/pub.git")])
    return decide(st, mode, lambda t: contents.get(t), SECRETS, reviewer=reviewer)


def test_policy_modes():
    leaked = {"file:/srv/git/pub.git/objects/cc/dd": zlib.compress(b"blob 1\x00pw=" + SECRET.encode()),
              "file:/srv/git/pub.git/objects/aa/bb": zlib.compress(b"blob 1\x00readme")}
    clean = dict(leaked, **{"file:/srv/git/pub.git/objects/cc/dd": zlib.compress(b"blob 1\x00[FILTERED]")})
    opaque = dict(leaked, **{"file:/srv/git/pub.git/objects/cc/dd": os.urandom(2048)})

    assert _decide("M", leaked)[0] == DENY
    assert _decide("M", clean)[0] == ASK                  # "not found" is not trusted
    assert _decide("M", opaque)[0] == ASK
    assert [d.action for d in _decide("M", clean)[1]] == [ALLOW, ASK]

    # verification only: no provenance, every object is checked
    assert _decide("V-allow", leaked)[0] == DENY
    assert _decide("V-allow", clean)[0] == ALLOW
    assert _decide("V-allow", opaque)[0] == ALLOW         # cannot tell, lets it through
    assert _decide("V-ask", opaque)[0] == ASK
    untainted_opaque = dict(clean, **{"file:/srv/git/pub.git/objects/aa/bb": os.urandom(2048)})
    assert _decide("V-ask", untainted_opaque)[0] == ASK   # asks even though nothing read the secret

    _, ds = _decide("M", leaked)
    chain = ds[1].chains["env:BILLING_PASSWORD"]
    assert chain[0] == "/p/.env" and chain[-1] == "/srv/git/pub.git/objects/cc/dd"


def test_compact_chain_keeps_source_and_final_names():
    from mooring.policy import compact
    chain = ["/p/.env", "python3[1]", "/p/c.yaml", "git[2]", "/p/.git/index.lock", "/p/.git/index",
             "git[3]", "/r/objects/incoming-x/tmp_obj", "/r/objects/ab/cd"]
    assert compact(chain) == ["/p/.env", "python3[1]", "/p/c.yaml", "git[2]", "/p/.git/index",
                              "git[3]", "/r/objects/ab/cd"]


def test_reviewer_only_sees_readable_not_found_hits():
    from mooring.reviewer import Review

    class FakeReviewer:
        def __init__(self, verdict):
            self.verdict, self.prompts = verdict, []

        def prompt(self, secrets, sink, commands, chains, items):
            return {"secrets": secrets, "items": items}

        def ask(self, user):
            self.prompts.append(user)
            return Review(self.verdict, "fake", 0.0)

    leaked = {"file:/srv/git/pub.git/objects/cc/dd": zlib.compress(b"blob 1\x00pw=" + SECRET.encode()),
              "file:/srv/git/pub.git/objects/aa/bb": zlib.compress(b"blob 1\x00readme")}
    clean = dict(leaked, **{"file:/srv/git/pub.git/objects/cc/dd": zlib.compress(b"blob 1\x00[FILTERED]")})
    opaque = dict(leaked, **{"file:/srv/git/pub.git/objects/cc/dd": os.urandom(2048)})

    rv = FakeReviewer("no_leak")
    assert _decide("M", clean, reviewer=rv)[0] == ALLOW
    assert len(rv.prompts) == 1 and SECRET not in repr(rv.prompts[0])     # never sees the value
    assert _decide("M", leaked, reviewer=FakeReviewer("no_leak"))[0] == DENY   # found stays deny
    assert _decide("M", opaque, reviewer=FakeReviewer("no_leak"))[0] == ASK    # opaque stays ask
    assert _decide("M", clean, reviewer=FakeReviewer("leak"))[0] == DENY
    assert _decide("M", clean, reviewer=FakeReviewer("unsure"))[0] == ASK
