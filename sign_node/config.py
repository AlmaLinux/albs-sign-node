# -*- mode:python; coding:utf-8; -*-
# author: Eugene Zamriy <ezamriy@cloudlinux.com>
# created: 2018-03-31

"""
CloudLinux Build System builds sign node configuration storage.
"""

from .utils.config import BaseConfig
from .utils.file_utils import normalize_path

__all__ = ["SignNodeConfig"]


DEFAULT_MASTER_URL = 'http://web_server:8000/api/v1/'
DEFAULT_WS_MASTER_URL = 'ws://web_server:8000/api/v1/'
DEFAULT_PULP_HOST = "http://pulp"
DEFAULT_PULP_USER = "pulp"
DEFAULT_PULP_PASSWORD = "test_pwd"
DEFAULT_PULP_CHUNK_SIZE = 8388608  # 8 MiB
DEFAULT_PULP_TIMEOUT = 45  # seconds
DEFAULT_PULP_UPLOAD_RETRIES = 3
DEFAULT_PULP_CHUNK_WORKERS = 4
# Max file size to allow parallel upload for
DEFAULT_PARALLEL_FILE_UPLOAD_SIZE = 524288000  # 500 MB
DEFAULT_PGP_PASSWORD = "test_pwd"
DEFAULT_SENTRY_DSN = ""
DEFAULT_SENTRY_ENVIRONMENT = "dev"
DEFAULT_SENTRY_TRACES_SAMPLE_RATE = 0.2
DEFAULT_JWT_TOKEN = "test_jwt"

COMMUNITY_KEY_SUFFIX = 'ALBS community repo'

GPG_SCENARIO_TEMPLATE = (
    '%no-protection\n'
    'Key-Type: RSA\n'
    'Key-Length: 4096\n'
    'Subkey-Type: default\n'
    'Subkey-Length: 4096\n'
    'Name-Real: {sign_key_uid}\n'
    'Expire-Date: 0\n'
)


class SignNodeConfig(BaseConfig):
    def __init__(self, config_file=None, **cmd_args):
        """
        Builds sign node configuration initialization.

        Parameters
        ----------
        config_file : str, optional
            Configuration file path.
        cmd_args : dict
            Command line arguments.
        """
        default_config = {
            "development_mode": False,
            "is_community_sign_node": False,
            "pgp_keys": [],
            "yubikey_keyids": [],
            "jwt_token": DEFAULT_JWT_TOKEN,
            "master_url": DEFAULT_MASTER_URL,
            "ws_master_url": DEFAULT_WS_MASTER_URL,
            "node_id": self.generate_node_id(postfix=".sign"),
            "working_dir": "/srv/alternatives/sign_node",
            "pulp_host": DEFAULT_PULP_HOST,
            "allowed_download_origins": [],
            "pulp_user": DEFAULT_PULP_USER,
            "pulp_password": DEFAULT_PULP_PASSWORD,
            "pulp_chunk_size": DEFAULT_PULP_CHUNK_SIZE,
            "pulp_timeout": DEFAULT_PULP_TIMEOUT,
            "pulp_upload_retries": DEFAULT_PULP_UPLOAD_RETRIES,
            "pulp_chunk_workers": DEFAULT_PULP_CHUNK_WORKERS,
            "parallel_upload_file_size": DEFAULT_PARALLEL_FILE_UPLOAD_SIZE,
            "dev_pgp_key_password": DEFAULT_PGP_PASSWORD,
            'sentry_dsn': DEFAULT_SENTRY_DSN,
            'sentry_environment': DEFAULT_SENTRY_ENVIRONMENT,
            'sentry_traces_sample_rate': DEFAULT_SENTRY_TRACES_SAMPLE_RATE,
            'immudb_username': None,
            'immudb_password': None,
            'immudb_database': None,
            'immudb_address': None,
            'immudb_public_key_file': None,
            'files_sign_cert_path': '/etc/pki/ima/ima-sign.key',
            'require_files_signature_platforms': [],
            'locks_dir_path': '/tmp/gpg_locks',
            'sign_key_workers': 2,
            'sign_prepare_workers': None,
            'sign_retries': 3,
            'notarization_workers': 8,
            'bitwarden_enabled': False,
            'bitwarden_username': None,
            'bitwarden_password': None,
            'bitwarden_password_file': None,
            'bitwarden_collection_id': None,
        }
        schema = {
            "development_mode": {"type": "boolean", "default": False},
            "is_community_sign_node": {"type": "boolean", "default": False},
            "pgp_keys": {"type": "list", "required": True},
            "yubikey_keyids": {"type": "list", "required": False},
            "node_id": {"type": "string", "required": True},
            "master_url": {"type": "string", "required": True},
            "ws_master_url": {"type": "string", "required": True},
            "working_dir": {"type": "string", "required": True,
                            "coerce": normalize_path},
            "pulp_host": {"type": "string", "nullable": False},
            # http(s) origins packages may be downloaded from besides
            # 'pulp_host', e.g. a separate Pulp content host
            "allowed_download_origins": {
                "type": "list", "required": False,
                "schema": {"type": "string"},
            },
            "pulp_user": {"type": "string", "nullable": False},
            "pulp_password": {"type": "string", "nullable": False},
            "pulp_chunk_size": {"type": "integer", "nullable": False},
            "pulp_timeout": {"type": "integer", "min": 1},
            "pulp_upload_retries": {"type": "integer", "min": 0},
            "pulp_chunk_workers": {"type": "integer", "min": 1},
            "parallel_upload_file_size": {"type": "integer", "nullable": False},
            "jwt_token": {"type": "string", "required": True},
            "dev_pgp_key_password": {"type": "string", "nullable": False},
            "sentry_dsn": {"type": "string", "nullable": True},
            "sentry_environment": {"type": "string", "nullable": True},
            "sentry_traces_sample_rate": {"type": "float", "nullable": True},
            'immudb_username': {'type': 'string', 'nullable': True},
            'immudb_password': {'type': 'string', 'nullable': True},
            'immudb_database': {'type': 'string', 'nullable': True},
            'immudb_address': {'type': 'string', 'nullable': True},
            'immudb_public_key_file': {'type': 'string', 'nullable': True},
            'files_sign_cert_path': {
                'type': 'string', 'required': False,
                'coerce': normalize_path,
            },
            'require_files_signature_platforms': {
                'type': 'list', 'required': False,
                'schema': {'type': 'string'},
            },
            'locks_dir_path': {'type': 'string', 'required': True},
            'sign_key_workers': {'type': 'integer', 'min': 1},
            'sign_prepare_workers': {
                'type': 'integer', 'min': 1, 'nullable': True,
            },
            'sign_retries': {'type': 'integer', 'min': 0},
            'notarization_workers': {'type': 'integer', 'min': 1},
            'bitwarden_enabled': {'type': 'boolean', 'default': False},
            'bitwarden_username': {'type': 'string', 'nullable': True},
            'bitwarden_password': {'type': 'string', 'nullable': True},
            'bitwarden_password_file': {'type': 'string', 'nullable': True},
            'bitwarden_collection_id': {'type': 'string', 'nullable': True},
        }
        super(SignNodeConfig, self).__init__(
            default_config, config_file, schema, **cmd_args
        )

    @property
    def codenotary_enabled(self) -> bool:
        return bool(self.immudb_username) and bool(self.immudb_password)
