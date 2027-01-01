"""Fixture families shared by the author and the recipe compiler."""
import hashlib
from pathlib import Path

BASE = 'devtools/bench/fixtures'
KEYS = ('ecdsa-p256', 'rsa2048', 'ecdsa-p384', 'rsa3072', 'mldsa65')
CONNECT_WORKERS = 4

# Each encoded file was checked by decoding and comparing to the plain file.
ROADS = {
    'roads.json': '9d50377334ebc60d9a925dfa8fd89d8a535f6d6ce4cbb57141bdf557dfd286c5',
    'roads.json.br': '19ab064f6d86f6e59fd45ac332cf03f475978c6f8b4caaf51ab193913b0b522a',
    'roads.json.gz': 'a210fc1ce9b6a36b2761254a11ddc834814ff265e71eebb30eca553c0dd1eb4d',
    'roads.json.zst': '08547aa482b4bdd89da8330ca240ddc5881df1c271ecae58db57eb3cedae41d4',
}


def check_roads():
    for name, digest in ROADS.items():
        if hashlib.sha256((Path(__file__).parent.parent / 'fixtures/json' / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'check and repin the plain and encoded roads together ({name})')


def identities():
    for group, keys in [('tls_identity', KEYS), ('wire_identity.no', KEYS[:1]),
                        ('wire_identity.yes', KEYS)]:
        for key in keys:
            for field in ('root.der', 'leaf.der', 'key.p8', 'client-root.der', 'client-leaf.der'):
                file = 'leaf-key.p8' if field == 'key.p8' else field
                yield f'[data.{group}.{key}.{field}]\nfile = "{BASE}/tls/{key}/{file}"'


def pki():
    def bind(selector, file):
        return f'[data.fixtures.pki.{selector}]\nfile = "{BASE}/{file}"'

    for size in ('1k', '10k', '100k', '5k-random', '5k-reasons'):
        for field in ('root.der', 'intermediate.der', 'crl.der', 'manifest.json', 'leaf.absent', 'leaf.revoked'):
            file = {'leaf.absent': 'leaf.der', 'leaf.revoked': 'leaf-revoked.der'}.get(field, field)
            yield bind(f'crl.{size}.{field}', f'pki/crl-{size}/{file}')
    for shape in ('linear-4', 'linear-8', 'alternate', 'crl-covered'):
        linear = shape.startswith('linear')
        for kind in (('ecdsa', 'rsa') if linear else ('ecdsa',)):
            directory = f'chain-{shape}-{kind}' if linear else f'chain-{shape}'
            for field in ('roots.der', 'chain.der', 'crls.der', 'manifest.json'):
                yield bind(f'chain.{shape}.{kind}.{field}', f'pki/{directory}/{field}')
    for kind in ('p384', 'rsa'):
        for field in ('root.der', 'intermediate.der', 'key.p8', 'manifest.json'):
            file = 'leaf-key.p8' if field == 'key.p8' else field
            yield bind(f'web.{kind}.{field}', f'pki/web-{kind}/{file}')
        for names in ('few', 'many'):
            prefix = f'web.{kind}.names.{names}'
            yield bind(f'{prefix}.leaf.der', f'pki/web-{kind}/leaf-{names}.der')
            yield bind(f'{prefix}.revoked.der', f'pki/web-{kind}/ocsp-{names}-revoked.der')
            yield f'[data.fixtures.pki.{prefix}.staple.none]'
            for staple in ('issuer', 'delegated'):
                yield bind(f'{prefix}.staple.{staple}', f'pki/web-{kind}/ocsp-{names}-{staple}.der')
    for key in KEYS:
        yield bind(f'key.{key}.plain.p8', f'tls/{key}/leaf-key.p8')
        yield bind(f'key.{key}.encrypted.p8', f'pki/keys/{key}.p8e')


def expand(source):
    return source.replace('# @identities', '\n'.join(identities())).replace('# @pki', '\n'.join(pki()))
