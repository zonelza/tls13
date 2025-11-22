"""
TLS 1.3 握手过程演示模块
"""

__version__ = '0.1.0'

from .tls_constants import *
from .tls_utils import *
from .tls_transcript import TranscriptHash, compute_transcript_hash
from .tls_extensions import *
from .tls_client_hello import build_client_hello, generate_client_random, parse_client_hello
from .tls_server_hello import (
    build_server_hello, generate_server_random,
    select_cipher_suite, select_supported_group, generate_key_pair,
    parse_server_hello
)
from .tls_key_exchange import compute_shared_secret

__all__ = [
    # Constants
    'HANDSHAKE_TYPE_CLIENT_HELLO',
    'HANDSHAKE_TYPE_SERVER_HELLO',
    'TLS_VERSION_1_3',
    'CIPHER_SUITES',
    'NAMED_GROUPS',
    'EXTENSION_TYPE',
    'SIGNATURE_SCHEMES',
    # Utils
    'to_bytes_uint8',
    'to_bytes_uint16',
    'to_bytes_uint24',
    'from_bytes_uint16',
    # Transcript
    'TranscriptHash',
    'compute_transcript_hash',
    # Client Hello
    'build_client_hello',
    'generate_client_random',
    'parse_client_hello',
    # Server Hello
    'build_server_hello',
    'generate_server_random',
    'select_cipher_suite',
    'select_supported_group',
    'generate_key_pair',
    'parse_server_hello',
    # Key Exchange
    'compute_shared_secret',
]

