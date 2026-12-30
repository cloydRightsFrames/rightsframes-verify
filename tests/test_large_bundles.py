"""A bundle of any size is checked in little memory, and none can exhaust its reader.

The ledger and the anchors are read as streams. The bundles here are signed with a key made for
the test, over as many entries as a test needs; the genuine ones in tests/fixtures show that
reading them in the smallest pieces changes nothing.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import tracemalloc
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rightsframes_verify import rf_verify as verifier

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
VECTORS = json.loads((Path(__file__).resolve().parent / 'data' / 'c2sp' / 'vectors.json').read_text(encoding='utf-8'))
TIME = '2026-12-30T08:00:00.000000Z'
KEY = Ed25519PrivateKey.from_private_bytes(b'\x07' * 32)


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _members(entries: int, anchored: tuple[int, ...], action: str = 'invoice.approve') -> dict[str, bytes]:
    """A ledger of `entries` entries, with an rf.anchor.v2 anchor over each count in `anchored`."""
    lines, heads, head = [], ['0' * 64], '0' * 64
    for index in range(1, entries + 1):
        payload = _json({'action': action, 'actor': f'agent-{index % 40}', 'n': index,
                         'input_sha256': _sha(str(index).encode())})
        entry = {'id': index, 'ts': TIME, 'entry_type': 'agent.action', 'payload': payload, 'prev_hash': head,
                 'entry_hash': _sha(f'{index}|{head}|{TIME}|agent.action|{payload}'.encode())}
        head = entry['entry_hash']
        heads.append(head)
        lines.append(_json(entry) + '\n')
    public = KEY.public_key()
    key_id = 'ed25519:' + _sha(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    anchors, previous = [], '0' * 64
    for seq, count in enumerate(anchored, 1):
        core = {'schema': 'rf.anchor.v2', 'seq': seq, 'created_at': TIME, 'ledger_count': count,
                'ledger_head': heads[count], 'prev_anchor_hash': previous, 'key_id': key_id}
        previous = _sha(_json(core).encode())
        signature = base64.b64encode(KEY.sign(previous.encode())).decode()
        anchors.append(_json({**core, 'anchor_hash': previous, 'signature': signature}) + '\n')
    members = {'ledger.jsonl': ''.join(lines).encode(), 'anchors.jsonl': ''.join(anchors).encode(),
               'signing_key.pub.pem': public.public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo)}
    manifest = {'schema': 'rf.evidence.v1', 'ledger_count': entries, 'ledger_head': head,
                'anchor_count': len(anchored), 'key_id': key_id,
                'files': {name: {'sha256': _sha(blob), 'bytes': len(blob)} for name, blob in members.items()}}
    return {**members, 'manifest.json': _json(manifest).encode()}


def _zip(members: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> io.BytesIO:
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', method) as archive:
        for name, blob in members.items():
            archive.writestr(name, blob)
    out.seek(0)
    return out


@pytest.fixture(scope='module')
def small() -> dict[str, bytes]:
    return _members(30, (0, 7, 7, 30))


def test_the_test_bundles_are_what_the_verifier_accepts(small, tmp_path):
    report = verifier.verify_bundle(_zip(small))  # a file open for reading does as well as a name
    assert (report['ledger_entries'], report['anchors'], report['unanchored_entries']) == (30, 4, 0)
    (tmp_path / 'bundle.zip').write_bytes(_zip(small).getvalue())
    assert verifier.verify_bundle(tmp_path / 'bundle.zip') == report


def test_ten_times_the_ledger_takes_no_more_memory():
    peaks = []
    for entries in (3_000, 30_000):  # about 1.3 MB and 13 MB of ledger
        bundle = _zip(_members(entries, (1, entries // 2, entries)))
        tracemalloc.start()
        try:
            assert verifier.verify_bundle(bundle)['ledger_entries'] == entries
            peaks.append(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
    assert peaks[1] < peaks[0] + 200_000 and peaks[1] < 4_000_000, peaks


@pytest.mark.parametrize('piece', [7, 1000])
@pytest.mark.parametrize('suite', ['v5', 'v6'])
def test_the_size_of_the_pieces_changes_nothing(monkeypatch, suite, piece):
    bundle = str(FIXTURES / suite / 'bundle.zip')
    report = verifier.verify_bundle(bundle)
    monkeypatch.setattr(verifier, 'CHUNK_BYTES', piece)
    assert verifier.verify_bundle(bundle) == report


def test_the_tree_grown_entry_by_entry_has_the_roots_of_the_go_reference():
    tree = verifier._Tree()
    for size, root in enumerate(VECTORS['roots']):
        assert tree.root() == root
        if size < len(VECTORS['leaves']):
            tree.add(VECTORS['leaves'][size])


@pytest.mark.parametrize('blob, match', [
    (b'{"a":1}', 'ledger is not newline-terminated'),
    (b'{"a":1}\n\n', 'ledger line 2 is blank'),
    (b'{"a":1}\n[]\n', 'ledger line 2 is not an object'),
    (b'{"a":1}\n\xff\n', 'ledger line 2 is not UTF-8'),
    (b'{"a":1}\n' + b' ' * 2_100_000 + b'{}\n', 'ledger line 2 exceeds size limit'),
    (b'{"a":1}\n' + b' ' * 4_000_000, 'ledger line 2 exceeds size limit'),
])
def test_lines_that_are_not_json_objects_of_a_sensible_length_are_refused(small, blob, match):
    bundle = verifier._Bundle(_zip({**small, 'ledger.jsonl': blob}), verifier.MAX_MEMBER_BYTES)
    with pytest.raises(verifier.VerificationError, match=match):
        list(bundle.objects('ledger.jsonl', 'ledger'))


def test_a_member_over_the_limit_is_refused_before_it_is_read(small, tmp_path, capsys):
    path = tmp_path / 'bundle.zip'
    path.write_bytes(_zip(small).getvalue())
    size = len(small['ledger.jsonl'])
    assert verifier.verify_bundle(path, max_member_bytes=size)['status'] == 'VERIFIED'
    with pytest.raises(verifier.VerificationError, match='member ledger.jsonl exceeds size limit'):
        verifier.verify_bundle(path, max_member_bytes=size - 1)
    with pytest.raises(verifier.VerificationError, match='member signing_key.pub.pem exceeds size limit'):
        verifier.verify_bundle(_zip({**small, 'signing_key.pub.pem': b' ' * (verifier.MAX_SMALL_MEMBER_BYTES + 1)}))
    # The command line sets the limit in GiB, and only for bundles.
    assert verifier.main([str(path), '--max-member-gib', '1', '--json']) == 10
    assert verifier.main([str(FIXTURES / 'v6' / 'receipt.json'), '--receipt', '--max-member-gib', '1', '--json']) == 1
    assert 'apply to bundles only' in capsys.readouterr().out
    for wrong in ('0', '-1', '1.5', 'many', '1e3'):
        with pytest.raises(SystemExit):
            verifier.main([str(path), '--max-member-gib', wrong])


@pytest.mark.parametrize('method', [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_only_stored_and_deflated_members_are_unpacked(small, method):
    assert verifier.verify_bundle(_zip(small, zipfile.ZIP_STORED))['status'] == 'VERIFIED'
    with pytest.raises(verifier.VerificationError, match='cannot read bundle: .* is neither stored nor deflated'):
        verifier.verify_bundle(_zip(small, method))


def test_an_archive_directory_that_fills_the_memory_is_refused():
    size = 50_000_000
    bundle = io.BytesIO(b'\x00' * size + struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 1, 1, size, 0, 0))
    tracemalloc.start()
    try:
        with pytest.raises(verifier.VerificationError, match='cannot read bundle: ValueError: the archive directory'):
            verifier.verify_bundle(bundle)
        assert tracemalloc.get_traced_memory()[1] < 5_000_000
    finally:
        tracemalloc.stop()


def test_more_anchors_than_anyone_makes_are_refused(small, monkeypatch):
    monkeypatch.setattr(verifier, 'MAX_ANCHORS', 3)
    with pytest.raises(verifier.VerificationError, match='bundle has more than 3 anchors'):
        verifier.verify_bundle(_zip(small))


@pytest.mark.parametrize('name', ['ledger.jsonl', 'anchors.jsonl'])
def test_a_bundle_that_changes_while_it_is_checked_is_refused(small, monkeypatch, name):
    """Between two readings another file takes a member's place, just as long and right in
    itself: a ledger whose hashes all fit, or anchors signed with the same key over one count
    more than the reading before had found."""
    other = _members(30, (0, 7, 8, 30), action='invoice.refused' if name == 'ledger.jsonl' else 'invoice.approve')
    assert len(other[name]) == len(small[name]) and other[name] != small[name]
    bundle, survey = _zip(small, zipfile.ZIP_STORED), verifier._survey_anchors
    place = bundle.getvalue().index(small[name])

    def survey_and_swap(anchors):
        found = survey(anchors)
        bundle.seek(place)
        bundle.write(other[name])
        return found

    monkeypatch.setattr(verifier, '_survey_anchors', survey_and_swap)
    monkeypatch.setattr(zipfile.ZipExtFile, '_update_crc', lambda self, data: None)  # a CRC is easy to forge
    with pytest.raises(verifier.VerificationError, match='the bundle changed while it was being checked'):
        verifier.verify_bundle(bundle)


def test_wrong_options_are_reported_before_anything_is_read(tmp_path):
    missing = tmp_path / 'missing.zip'
    for options, match in (({'require_full_pin': True}, 'needs at least one --pin-anchor'),
                           ({'witnesses': ['nonsense']}, '--witness: '),
                           ({'witness_quorum': 1}, '--witness-quorum must be between 1'),
                           ({'require_witnessed_head': True}, 'need at least one --witness')):
        with pytest.raises(verifier.VerificationError, match=match):
            verifier.verify_bundle(missing, **options)
    with pytest.raises(verifier.VerificationError, match='cannot read bundle: FileNotFoundError'):
        verifier.verify_bundle(missing)
