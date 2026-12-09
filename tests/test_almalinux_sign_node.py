from unittest.mock import patch

import almalinux_sign_node
from sign_node.config import SignNodeConfig


@patch('almalinux_sign_node.sentry_sdk')
def test_sentry_gets_no_local_variables(sentry_sdk):
    # the passphrases are local variables of the signing code
    almalinux_sign_node.init_sentry(
        SignNodeConfig(sentry_dsn='https://key@sentry.example.com/1')
    )
    kwargs = sentry_sdk.init.call_args.kwargs
    assert kwargs['dsn'] == 'https://key@sentry.example.com/1'
    assert kwargs['include_local_variables'] is False


@patch('almalinux_sign_node.sentry_sdk')
def test_sentry_disabled(sentry_sdk):
    almalinux_sign_node.init_sentry(SignNodeConfig(sentry_dsn=''))
    sentry_sdk.init.assert_not_called()
