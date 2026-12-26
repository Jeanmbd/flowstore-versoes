"""Confere o instalador que espera em pendente/ e, com "assinar", grava pendente/versao.txt.

A chave e a senha chegam pelas variáveis CHAVE e SENHA, do cofre do GitHub. O formato da chave é o
do Assinador do FlowStore. Nada aqui escreve a chave ou a senha, nem em caso de erro.
"""
import hashlib
import json
import os
import re
import sys
from pathlib import Path

PASTA = Path(__file__).parent / 'pendente'


def conferir():
    texto = (PASTA / 'para-assinar.json').read_bytes()
    pacote = json.loads(texto)
    versao, arquivo = pacote['versao'], pacote['arquivo']
    if not re.fullmatch(r'\d+\.\d+\.\d+', versao) or arquivo != f'FlowStore-{versao}.exe':
        sys.exit('A versão ou o nome do instalador está errado.')
    dados = (PASTA / arquivo).read_bytes()
    if len(dados) != pacote['tamanho'] or hashlib.sha256(dados).hexdigest() != pacote['sha256']:
        sys.exit('O instalador não é o que está em para-assinar.json.')
    return texto, pacote


def assinar(texto, arquivo_da_chave, senha, publica):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not arquivo_da_chave or not senha:
        sys.exit('Falta CHAVE ou SENHA no cofre "Publicar".')
    try:
        chave = json.loads(arquivo_da_chave.lstrip('\ufeff'))
        formato = chave['formato']
    except (ValueError, KeyError, TypeError):
        formato = ''
    if formato != 'flowstore-chave-1':
        sys.exit('CHAVE não é o conteúdo inteiro de um arquivo .chave do Assinador.')
    if chave['publica'] != publica:
        sys.exit('Esta não é a chave principal, que os programas instalados conhecem.')
    derivada = hashlib.pbkdf2_hmac('sha256', senha.encode(), bytes.fromhex(chave['sal']), chave['iteracoes'], 32)
    try:
        d = AESGCM(derivada).decrypt(bytes.fromhex(chave['unico']), bytes.fromhex(chave['cifrada'] + chave['selo']),
                                     publica.encode())
    except InvalidTag:
        sys.exit('SENHA não abre a chave.')
    privada = ec.derive_private_key(int.from_bytes(d, 'big'), ec.SECP256R1())
    r, s = decode_dss_signature(privada.sign(texto, ec.ECDSA(hashes.SHA256())))
    # Confere com a pública do repositório: nunca publicar o que a loja vai recusar.
    ponto = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex('04' + publica))
    ponto.verify(encode_dss_signature(r, s), texto, ec.ECDSA(hashes.SHA256()))
    return b'FLOWSTORE-1 ' + f'{r:064x}{s:064x}'.encode() + b'\n' + texto


def main():
    texto, pacote = conferir()
    if sys.argv[1:] == ['assinar']:
        publica = (PASTA.parent / 'chave-publica.txt').read_text().strip()
        # O cofre pode guardar uma quebra de linha colada junto com a senha.
        pronto = assinar(texto, os.environ.get('CHAVE', ''), os.environ.get('SENHA', '').strip('\r\n'), publica)
        (PASTA / 'versao.txt').write_bytes(pronto)
        (PASTA / 'novidades.md').write_text(''.join(f'- {n}\n' for n in pacote['novidades']), encoding='utf-8')
    print(pacote['versao'])


if __name__ == '__main__':
    main()
