"""--disclosure: the private part of an entry, checked against the digest in the ledger.

The ledger, the anchors and the receipt are made here from docs/EVIDENCE-BUNDLE-SPEC.md alone,
with keys of the test, so that these tests also say that the document is enough to do it.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rightsframes_verify import rf_verify as verifier

mldsa = pytest.importorskip('cryptography.hazmat.primitives.asymmetric.mldsa')

TIME = '2026-12-30T08:00:00.000000Z'
CONTENT = {2: '{"name":"Ada Lovelace","reason":"r\u00e9f \U0001f600"}', 4: '{"name":"Grace Hopper"}'}
SALTS = {2: '11' * 64, 4: '22' * 64}


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(salt: str, content: str) -> str:
    return _sha(b'rf.private.v1\x00' + bytes.fromhex(salt) + content.encode())


def _pem(public) -> str:
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class Node:
    """Five entries, the second and the fourth with a private part; an anchor after entry 1,
    one after entry 2, and one after entry 4."""

    def __init__(self) -> None:
        self.ed = Ed25519PrivateKey.from_private_bytes(b'\x09' * 32)
        self.pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(b'\x0a' * 32)
        raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
        self.key_id = 'ed25519:' + _sha(self.ed.public_key().public_bytes(*raw))
        self.pq_key_id = 'mldsa65:' + _sha(self.pq.public_key().public_bytes(*raw))
        self.entries, head = [], '0' * 64
        for index in range(1, 6):
            payload = {'decision': 'approved', 'n': index}
            if index in CONTENT:
                payload['private_sha256'] = _digest(SALTS[index], CONTENT[index])
            if index == 5:
                payload['private_sha256'] = 'not a digest'
            text = _json(payload)
            head_before, head = head, _sha(f'{index}|{head}|{TIME}|loan.decided|{text}'.encode())
            self.entries.append({'id': index, 'ts': TIME, 'entry_type': 'loan.decided', 'payload': text,
                                 'prev_hash': head_before, 'entry_hash': head})
        self.anchors, previous = [], '0' * 64
        for seq, count in enumerate((1, 2, 4), 1):
            core = {'schema': 'rf.anchor.v4', 'seq': seq, 'created_at': TIME, 'ledger_count': count,
                    'ledger_head': self.entries[count - 1]['entry_hash'], 'prev_anchor_hash': previous,
                    'key_id': self.key_id, 'pq_key_id': self.pq_key_id,
                    'merkle_root': self._root(0, count).hex()}
            previous = _sha(_json(core).encode())
            message = previous.encode()
            self.anchors.append({**core, 'anchor_hash': previous,
                                 'signature': base64.b64encode(self.ed.sign(message)).decode(),
                                 'pq_signature': base64.b64encode(self.pq.sign(message, b'rf.anchor.v4')).decode()})

    def _root(self, begin: int, end: int) -> bytes:  # RFC 9162, section 2.1.1
        if end - begin == 1:
            return hashlib.sha256(b'\x00' + bytes.fromhex(self.entries[begin]['entry_hash'])).digest()
        split = begin + (1 << ((end - begin - 1).bit_length() - 1))
        return hashlib.sha256(b'\x01' + self._root(begin, split) + self._root(split, end)).digest()

    def pin(self, seq: int) -> tuple[int, str]:
        return seq, self.anchors[seq - 1]['anchor_hash']

    def bundle(self, path: Path, anchors: int = 3) -> Path:
        members = {'ledger.jsonl': ''.join(_json(entry) + '\n' for entry in self.entries),
                   'anchors.jsonl': ''.join(_json(anchor) + '\n' for anchor in self.anchors[:anchors]),
                   'signing_key.pub.pem': _pem(self.ed.public_key()),
                   'signing_key_mldsa65.pub.pem': _pem(self.pq.public_key())}
        manifest = {'schema': 'rf.evidence.v2', 'ledger_count': 5, 'ledger_head': self.entries[-1]['entry_hash'],
                    'anchor_count': anchors, 'key_id': self.key_id, 'pq_key_id': self.pq_key_id,
                    'files': {name: {'sha256': _sha(text.encode()), 'bytes': len(text.encode())}
                              for name, text in members.items()}}
        with zipfile.ZipFile(path, 'w') as archive:
            for name, text in {**members, 'manifest.json': _json(manifest)}.items():
                archive.writestr(name, text)
        return path

    def receipt(self, path: Path) -> Path:
        """For entry 2, the last of the two that anchor 2 covers."""
        leaf = _sha(b'\x00' + bytes.fromhex(self.entries[0]['entry_hash']))
        path.write_text(_json({'schema': 'rf.receipt.v1', 'entry': self.entries[1], 'leaf_index': 1, 'tree_size': 2,
                               'inclusion_path': [leaf], 'anchor': self.anchors[1],
                               'signing_key_pem': _pem(self.ed.public_key()),
                               'pq_signing_key_pem': _pem(self.pq.public_key())}), encoding='utf-8')
        return path

    def disclosure(self, path: Path, entry_id: int, /, **changed) -> str:
        document = {'schema': 'rf.disclosure.v1', 'entry_id': entry_id,
                    'entry_hash': self.entries[entry_id - 1]['entry_hash'], 'salt': SALTS.get(entry_id, '33' * 64),
                    'content': CONTENT.get(entry_id, '{}'), **changed}
        path.write_text(json.dumps({name: value for name, value in document.items() if value is not None}),
                        encoding='utf-8')
        return str(path)


@pytest.fixture(scope='module')
def node() -> Node:
    return Node()


def _run(*args) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = verifier.main([*map(str, args), '--json'])
    return code, json.loads(out.getvalue())


def test_a_bundle_and_a_receipt_with_what_their_entries_committed_to(node, tmp_path):
    two, four = node.disclosure(tmp_path / '2.json', 2), node.disclosure(tmp_path / '4.json', 4)
    bundle, receipt = node.bundle(tmp_path / 'b.zip'), node.receipt(tmp_path / 'r.json')
    seq, digest = node.pin(3)
    code, report = _run(bundle, '--disclosure', four, '--disclosure', two, '--pin-anchor', f'{seq}:{digest}')
    assert (code, report['trust_level'], report['disclosed_entries']) == (0, 'anchor_pinned', [2, 4])
    seq, digest = node.pin(2)
    code, report = _run(receipt, '--receipt', '--disclosure', two, '--pin-anchor', f'{seq}:{digest}')
    assert (code, report['trust_level'], report['disclosed_entries']) == (0, 'anchor_pinned', [2])
    # Without a pin the disclosure earns nothing more than the bundle does.
    assert _run(bundle, '--disclosure', two)[0] == 10
    for path in (bundle, receipt):
        code, report = _run(path, *(['--receipt'] if path == receipt else []))
        assert code == 10 and 'disclosed_entries' not in report


@pytest.mark.parametrize('changed, error', [
    ({'content': '{"name":"Ada Lovelace"}'}, 'is not what entry 2 committed to'),
    ({'content': CONTENT[2] + ' '}, 'is not what entry 2 committed to'),
    ({'content': CONTENT[4], 'salt': SALTS[4]}, 'is not what entry 2 committed to'),
    ({'salt': '00' * 64}, 'is not what entry 2 committed to'),
    ({'salt': '11' * 32}, 'malformed salt'), ({'salt': 'AA' * 64}, 'malformed salt'), ({'salt': 7}, 'malformed salt'),
    ({'entry_hash': 'ab' * 32}, 'is for another entry 2'), ({'entry_hash': None}, 'has unexpected fields'),
    ({'entry_hash': 'x'}, 'malformed entry_hash'), ({'schema': 'rf.disclosure.v2'}, 'unsupported schema'),
    ({'more': 1}, 'has unexpected fields'), ({'content': {}}, 'content is not a string'),
    ({'content': '\ud800'}, 'content is not encodable'), ({'entry_id': '2'}, 'invalid entry_id'),
    ({'entry_id': True}, 'invalid entry_id'), ({'entry_id': 0}, 'invalid entry_id'),
])
def test_anything_else_fails(node, tmp_path, changed, error):
    disclosure = node.disclosure(tmp_path / 'd.json', 2, **changed)
    for args in ((node.bundle(tmp_path / 'b.zip'),), (node.receipt(tmp_path / 'r.json'), '--receipt')):
        code, report = _run(*args, '--disclosure', disclosure)
        assert code == 1 and error in report['error'], report


def test_one_wrong_among_right_ones_fails(node, tmp_path):
    right, wrong = node.disclosure(tmp_path / 'a.json', 2), node.disclosure(tmp_path / 'b.json', 2, content='{}')
    code, report = _run(node.bundle(tmp_path / 'b.zip'), '--disclosure', right, '--disclosure', wrong)
    assert code == 1 and 'b.json is not what entry 2 committed to' in report['error']


@pytest.mark.parametrize('entry_id, error', [
    (1, 'entry 1 has no private part'), (5, 'entry 5 has no private part'), (6, 'the bundle has no entry 6')])
def test_an_entry_without_a_private_part(node, tmp_path, entry_id, error):
    disclosure = node.disclosure(tmp_path / 'd.json', min(entry_id, 5), entry_id=entry_id)
    code, report = _run(node.bundle(tmp_path / 'b.zip'), '--disclosure', disclosure)
    assert code == 1 and error in report['error']


def test_what_is_held_has_to_reach_the_disclosed_entry(node, tmp_path):
    """The bundle verifies either way, but the pin says nothing about the entry asked about."""
    bundle, four = node.bundle(tmp_path / 'b.zip'), node.disclosure(tmp_path / '4.json', 4)
    seq, digest = node.pin(2)
    assert _run(bundle, '--pin-anchor', f'{seq}:{digest}')[0] == 0
    code, report = _run(bundle, '--pin-anchor', f'{seq}:{digest}', '--disclosure', four)
    assert code == 1 and 'entry 4 is not covered by what you pinned (entries 1..2)' in report['error']
    code, report = _run(node.bundle(tmp_path / 'c.zip', anchors=2), '--disclosure', four)
    assert code == 1 and 'entry 4 is not covered by any anchor (entries 1..2)' in report['error']


def test_a_receipt_for_another_entry(node, tmp_path):
    code, report = _run(node.receipt(tmp_path / 'r.json'), '--receipt',
                        '--disclosure', node.disclosure(tmp_path / '4.json', 4))
    assert code == 1 and 'is for entry 4, the receipt for entry 2' in report['error']


def test_a_disclosure_does_not_go_with_a_consistency_proof(node, tmp_path):
    code, report = _run(node.receipt(tmp_path / 'r.json'), '--consistency',
                        '--disclosure', node.disclosure(tmp_path / '2.json', 2))
    assert code == 1 and 'applies to bundles and receipts only' in report['error']


def test_hostile_files(node, tmp_path, monkeypatch):
    bundle = node.bundle(tmp_path / 'b.zip')
    for text, error in ((b'{"schema":1,"schema":2}', 'duplicate'), (b'[]', 'unexpected fields'), (b'\xff', 'not UTF-8'),
                        (b' ' * (verifier.MAX_DISCLOSURE_BYTES + 1), 'exceeds size limit')):
        (tmp_path / 'd.json').write_bytes(text)
        code, report = _run(bundle, '--disclosure', tmp_path / 'd.json')
        assert code == 1 and error in report['error'], report
    assert 'cannot read disclosure' in _run(bundle, '--disclosure', tmp_path / 'none.json')[1]['error']
    monkeypatch.setattr(verifier, 'MAX_DISCLOSURES', 1)
    two = node.disclosure(tmp_path / '2.json', 2)
    assert 'more than 1 disclosures' in _run(bundle, '--disclosure', two, '--disclosure', two)[1]['error']


@pytest.mark.skipif(not all(map(shutil.which, ('jq', 'sha256sum', 'bash'))), reason='needs bash, jq and sha256sum')
def test_the_command_in_the_specification_finds_the_same_digest(node, tmp_path):
    """The digest needs no program of ours: the document's own shell command makes it."""
    spec = (Path(__file__).resolve().parents[1] / 'docs' / 'EVIDENCE-BUNDLE-SPEC.md').read_text(encoding='utf-8')
    command = re.search(r'```bash\n(\{ printf .*?sha256sum)\n```', spec, re.S)
    assert command, 'the specification has lost its command'
    node.disclosure(tmp_path / 'disclosure.json', 2)
    # By its path, because Windows would look for the name in its own folder first and find WSL there. And
    # from a file: Git's shell on Windows takes the backslashes out of a command on its command line.
    (tmp_path / 'digest.sh').write_text(command[1] + '\n', encoding='utf-8', newline='\n')
    done = subprocess.run([shutil.which('bash'), 'digest.sh'], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0 and done.stdout.split()[0] == json.loads(node.entries[1]['payload'])['private_sha256']
