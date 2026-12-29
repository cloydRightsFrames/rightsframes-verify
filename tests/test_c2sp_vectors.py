"""The witnessed-checkpoint code agrees with the Go reference implementations of C2SP.

tests/data/c2sp/vectors.json was written by golang.org/x/mod (signed notes) and
transparency-dev formats and merkle (checkpoints, cosignatures, RFC 6962 trees): code that
shares nothing with this package. See tests/data/c2sp/README.md.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rightsframes_verify import rf_witness as witness

VECTORS = json.loads((Path(__file__).resolve().parent / 'data' / 'c2sp' / 'vectors.json').read_text(encoding='utf-8'))
NOW = 1_800_000_000


def _raw(seed_hex: str) -> bytes:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_merkle_roots_match_the_go_reference():
    leaves = [bytes.fromhex(leaf) for leaf in VECTORS['leaves']]
    for size, root in enumerate(VECTORS['roots']):
        assert witness.merkle_root(leaves[:size]).hex() == root


def test_every_consistency_proof_from_the_go_reference_verifies_and_no_bent_one_does():
    roots = [bytes.fromhex(root) for root in VECTORS['roots']]
    assert len(VECTORS['consistency']) == 190
    for case in VECTORS['consistency']:
        size1, size2 = case['size1'], case['size2']
        nodes = [bytes.fromhex(node) for node in case['proof']]
        assert witness.verify_consistency(size1, size2, nodes, roots[size1], roots[size2])
        assert not witness.verify_consistency(size1, size2, nodes, roots[size2], roots[size1]) or size1 == size2
        if nodes:
            bent = [bytes([nodes[0][0] ^ 1]) + nodes[0][1:]] + nodes[1:]
            assert not witness.verify_consistency(size1, size2, bent, roots[size1], roots[size2])
            assert not witness.verify_consistency(size1, size2, nodes[:-1], roots[size1], roots[size2])


def test_verifier_keys_match_the_go_reference():
    assert witness.vkey(VECTORS['origin'], 0x01, _raw(VECTORS['log_seed'])) == VECTORS['log_vkey']
    assert witness.vkey(VECTORS['witness_name'], 0x04, _raw(VECTORS['witness_seed'])) == VECTORS['witness_vkey']
    assert witness.parse_vkey(VECTORS['witness_vkey'])['public_raw'] == _raw(VECTORS['witness_seed'])


def test_a_checkpoint_cosigned_in_go_verifies_and_a_changed_one_does_not():
    note = VECTORS['cosigned_note'].encode()
    keys = {'log_public_raw': _raw(VECTORS['log_seed']),
            'witnesses': [witness.parse_vkey(VECTORS['witness_vkey'])], 'quorum': 1, 'now': NOW}
    report = witness.verify_rightsframes_checkpoint(note, VECTORS['leaves'], **keys)
    assert report['size'] == VECTORS['checkpoint_size']
    assert [cosigner['name'] for cosigner in report['cosigners']] == [VECTORS['witness_name']]
    changed = note.replace(b'\n13\n', b'\n12\n', 1)
    assert changed != note
    with pytest.raises(ValueError, match='does not match'):
        witness.verify_rightsframes_checkpoint(changed, VECTORS['leaves'], **keys)


def test_a_log_has_one_name_so_witnesses_see_one_history():
    # Signed by the log and cosigned by the witness, both valid: only the name decides.
    # Up to 0.1.0 it began with rightsframes/. A node that could use either name could have
    # witnesses cosign a different history under each.
    log_key, witness_key = (Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTORS[seed]))
                            for seed in ('log_seed', 'witness_seed'))
    size, name = VECTORS['checkpoint_size'], VECTORS['witness_name']
    root = base64.b64encode(bytes.fromhex(VECTORS['roots'][size])).decode()

    def cosigned(origin):
        text = f'{origin}\n{size}\n{root}\n'.encode()
        digest = witness.key_hash(origin, 0x01, _raw(VECTORS['log_seed']))
        cosigner = witness.key_hash(name, 0x04, _raw(VECTORS['witness_seed']))
        cosignature = witness.sign_cosignature(witness_key, 0x04, name, text, NOW - 60)
        return (text + b'\n' + witness.signature_line(origin, digest, log_key.sign(text))
                + witness.signature_line(name, cosigner, cosignature))

    keys = {'log_public_raw': _raw(VECTORS['log_seed']),
            'witnesses': [witness.parse_vkey(VECTORS['witness_vkey'])], 'quorum': 1, 'now': NOW}
    genesis = VECTORS['leaves'][0]
    assert VECTORS['origin'] == f'rightsframes.online/anchor-log/{genesis}'
    report = witness.verify_rightsframes_checkpoint(cosigned(VECTORS['origin']), VECTORS['leaves'], **keys)
    assert [cosigner['name'] for cosigner in report['cosigners']] == [name]
    for other in (f'rightsframes/anchor-log/{genesis}', f'example.org/anchor-log/{genesis}',
                  f'rightsframes.online/anchor-log/{VECTORS["leaves"][1]}'):
        with pytest.raises(ValueError, match='another log'):
            witness.verify_rightsframes_checkpoint(cosigned(other), VECTORS['leaves'], **keys)
