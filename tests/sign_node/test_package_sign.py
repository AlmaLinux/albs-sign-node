from unittest.mock import patch, MagicMock

import pytest

from sign_node import package_sign
from sign_node.package_sign import (
    PackageSignError,
    sign_rpm_package,
    sign_rpm_packages,
)

KEYID = 'AABBCCDD11223344'


@patch('sign_node.package_sign.plumbum')
def test_sign_rpm_package(plumbum):
    pexpect_run = 'sign_node.package_sign.pexpect.run'
    rpm_sign = MagicMock()
    rpm_sign.run = MagicMock(return_value=(0, '', ''))
    plumbum.local = {'rpmsign': rpm_sign}

    with patch(pexpect_run, return_value=(None, None)):
        with pytest.raises(PackageSignError):
            sign_rpm_package('path', KEYID, 'password')

    with patch(pexpect_run, return_value=(None, 1)):
        with pytest.raises(PackageSignError):
            sign_rpm_package('path', KEYID, 'password', retries=0)

    with patch(pexpect_run, return_value=(None, 0)):
        sign_rpm_package('path', KEYID, 'password')


@patch('sign_node.package_sign.gnupg')
@patch('sign_node.package_sign.plumbum')
def test_sign_rpm_packages(plumbum, gnupg, tmp_path):
    rpm_sign = MagicMock()
    rpm_sign.run = MagicMock(return_value=(0, '', ''))
    gpgconf = MagicMock()
    gpgconf.run = MagicMock(return_value=(0, '', ''))
    plumbum.local = {'rpmsign': rpm_sign, 'gpgconf': gpgconf}
    gnupg.GPG.return_value.gen_key.return_value.fingerprint = 'THROWAWAY'
    paths = [f'/tmp/pkg{i}.rpm' for i in range(5)]
    signed = []

    def pexpect_run(command, args, **_):
        assert command == 'rpmsign'
        signed.append(args[-1])
        return None, 0

    with patch('sign_node.package_sign.pexpect.run', side_effect=pexpect_run):
        sign_rpm_packages(
            paths,
            KEYID,
            'password',
            sign_files=True,
            locks_dir_path=str(tmp_path),
            key_workers=2,
            prepare_workers=3,
        )

    rpmsign_calls = [
        call.kwargs['args'] for call in rpm_sign.run.call_args_list
    ]
    for path in paths:
        assert ['--delsign', path] in rpmsign_calls
        prepared = [
            args
            for args in rpmsign_calls
            if args[:2] == ['--resign', '--signfiles'] and args[-1] == path
        ]
        assert len(prepared) == 1
        assert '_gpg_name THROWAWAY' in prepared[0]
    assert sorted(signed) == sorted(paths)
    # the throwaway key's gpg-agent is stopped afterwards
    assert gpgconf.run.call_args.kwargs['args'][-2:] == ['--kill', 'gpg-agent']

    # without file signing there is no throwaway key at all
    gnupg.GPG.reset_mock()
    rpm_sign.run.reset_mock()
    with patch('sign_node.package_sign.pexpect.run', return_value=(None, 0)):
        sign_rpm_packages(
            paths[:1], KEYID, 'password', locks_dir_path=str(tmp_path)
        )
    gnupg.GPG.assert_not_called()
    assert [c.kwargs['args'] for c in rpm_sign.run.call_args_list] == [
        ['--delsign', paths[0]]
    ]

    # a failing signature is reported
    with patch('sign_node.package_sign.pexpect.run', return_value=(None, 1)):
        with pytest.raises(PackageSignError):
            sign_rpm_packages(
                paths,
                KEYID,
                'password',
                locks_dir_path=str(tmp_path),
                retries=0,
            )


@patch('sign_node.package_sign.time.sleep')
@patch('sign_node.package_sign.plumbum')
def test_sign_rpm_package_retries(plumbum, sleep):
    pexpect_run = 'sign_node.package_sign.pexpect.run'
    gpgconf = MagicMock()
    plumbum.local = {'gpgconf': gpgconf}
    sign = dict(delete_old_signatures=False, with_locks=False, retries=2)

    # the card comes back after scdaemon is restarted
    with patch(pexpect_run, side_effect=[(b'', 1), (b'', 1), (b'', 0)]) as run:
        sign_rpm_package('path', KEYID, 'password', **sign)
    assert run.call_count == 3
    assert [c.kwargs['args'] for c in gpgconf.run.call_args_list] == [
        ['--kill', 'scdaemon']
    ] * 2
    assert [c.args[0] for c in sleep.call_args_list] == [5, 10]

    # the attempts are limited
    with patch(pexpect_run, return_value=(b'', 1)) as run:
        with pytest.raises(PackageSignError):
            sign_rpm_package('path', KEYID, 'password', **sign)
    assert run.call_count == 3

    # a failure caused by a restart made by another thread does not
    # restart scdaemon once more
    gpgconf.run.reset_mock()

    def restarted_meanwhile(**_):
        package_sign._restart_scdaemon(package_sign._scdaemon_restarts)
        return (b'', 1) if gpgconf.run.call_count == 1 else (b'', 0)

    with patch(pexpect_run, side_effect=restarted_meanwhile):
        sign_rpm_package('path', KEYID, 'password', **sign)
    assert gpgconf.run.call_count == 2


SIGN_WITHOUT_LOCKS = dict(delete_old_signatures=False, with_locks=False)


@pytest.mark.parametrize(
    'path',
    [
        '/work/1/x$(touch${IFS}pwned).rpm',
        '/work/1/x;id;.rpm',
        "/work/1/x'\"`id`\".rpm",
        '/work/1/x|id>pwned&.rpm',
    ],
)
def test_sign_rpm_package_runs_no_shell(path):
    with patch(
        'sign_node.package_sign.pexpect.run', return_value=(b'', 0)
    ) as run:
        sign_rpm_package(path, KEYID, 'password', **SIGN_WITHOUT_LOCKS)

    # rpmsign itself is started, the path is one argument as it is
    assert run.call_args.kwargs['command'] == 'rpmsign'
    assert run.call_args.kwargs['args'] == [
        '--rpmv3',
        '--resign',
        '-D',
        f'_gpg_name {KEYID}',
        path,
    ]


def test_sign_rpm_package_arguments():
    pexpect_run = 'sign_node.package_sign.pexpect.run'

    # the same rpmsign options as before, several space-separated paths
    with patch(pexpect_run, return_value=(b'', 0)) as run:
        sign_rpm_package(
            '/w/a.rpm /w/b.rpm',
            KEYID,
            'password',
            sign_files=True,
            sign_files_cert_path='/etc/pki/ima/key',
            **SIGN_WITHOUT_LOCKS,
        )
    assert run.call_args.kwargs['args'] == [
        '--rpmv3',
        '--resign',
        '--signfiles',
        '--fskpath',
        '/etc/pki/ima/key',
        '-D',
        f'_gpg_name {KEYID}',
        '/w/a.rpm',
        '/w/b.rpm',
    ]
    assert run.call_args.kwargs['events'] == {
        'Enter passphrase:.*': 'password\r'
    }
    assert run.call_args.kwargs['env'] == {'LC_ALL': 'en_US.UTF-8'}

    # a list of paths works the same way
    with patch(pexpect_run, return_value=(b'', 0)) as run:
        sign_rpm_package(
            ['/w/a.rpm', '/w/b.rpm'], KEYID, 'password', **SIGN_WITHOUT_LOCKS
        )
    assert run.call_args.kwargs['args'][-2:] == ['/w/a.rpm', '/w/b.rpm']


@pytest.mark.parametrize(
    'path, keyid',
    [
        ('--define=x /w/a.rpm', KEYID),
        ('-D', KEYID),
        ('', KEYID),
        ('/w/a.rpm', '%(touch pwned)'),
        ('/w/a.rpm', f'{KEYID} %{{lua: os.execute("id")}}'),
        ('/w/a.rpm', 'keyid'),
    ],
)
def test_sign_rpm_package_rejects_arguments(path, keyid):
    with patch('sign_node.package_sign.pexpect.run') as run:
        with pytest.raises(PackageSignError):
            sign_rpm_package(path, keyid, 'password', **SIGN_WITHOUT_LOCKS)
    run.assert_not_called()


def test_sign_rpm_package_hides_passphrase(caplog):
    pexpect_run = 'sign_node.package_sign.pexpect.run'
    output = b'Enter passphrase: s3cret-pass\r\nerror: gpg failed\r\n'

    # a timeout: the output stays out of the error reported to the server
    with patch(pexpect_run, return_value=(output, None)):
        with pytest.raises(PackageSignError) as err:
            sign_rpm_package(
                '/w/a.rpm', KEYID, 's3cret-pass', **SIGN_WITHOUT_LOCKS
            )
    assert 's3cret-pass' not in str(err.value)
    assert 'gpg failed' not in str(err.value)
    assert 'gpg failed' in caplog.text
    assert 's3cret-pass' not in caplog.text

    # a failure: the logged output is redacted as well
    caplog.clear()
    with patch(pexpect_run, return_value=(output, 1)):
        with pytest.raises(PackageSignError) as err:
            sign_rpm_package(
                '/w/a.rpm',
                KEYID,
                's3cret-pass',
                retries=0,
                **SIGN_WITHOUT_LOCKS,
            )
    assert 's3cret-pass' not in str(err.value)
    assert 'gpg failed' in caplog.text
    assert 's3cret-pass' not in caplog.text


def test_sign_rpm_package_real_process(tmp_path):
    """
    Runs the real pexpect with rpmsign replaced by a script that records
    its arguments and the passphrase it is given.
    """
    record = tmp_path / 'record'
    fake_rpmsign = tmp_path / 'rpmsign'
    fake_rpmsign.write_text(
        '#!/bin/bash\n'
        f'printf "%s\\n" "$@" > {record}\n'
        'read -r -p "Enter passphrase: " -s passphrase\n'
        f'echo "passphrase=$passphrase" >> {record}\n'
    )
    fake_rpmsign.chmod(0o755)
    path = str(tmp_path / 'x$(touch${IFS}pwned);touch${IFS}pwned2;.rpm')
    real_run = package_sign.pexpect.run

    def run(command, **kwargs):
        assert command == 'rpmsign'
        return real_run(str(fake_rpmsign), **kwargs)

    with patch('sign_node.package_sign.pexpect.run', side_effect=run):
        sign_rpm_package(path, KEYID, 'password', **SIGN_WITHOUT_LOCKS)

    assert record.read_text().splitlines() == [
        '--rpmv3',
        '--resign',
        '-D',
        f'_gpg_name {KEYID}',
        path,
        'passphrase=password',
    ]
    assert not (tmp_path / 'pwned').exists()
    assert not (tmp_path / 'pwned2').exists()


@patch('sign_node.package_sign.plumbum')
def test_sign_rpm_packages_path_with_spaces(plumbum, tmp_path):
    rpm_sign = MagicMock()
    rpm_sign.run = MagicMock(return_value=(0, '', ''))
    plumbum.local = {'rpmsign': rpm_sign, 'gpgconf': MagicMock()}
    path = '/srv/sign node/1/rpms/7/a.rpm'
    with patch(
        'sign_node.package_sign.pexpect.run', return_value=(b'', 0)
    ) as run:
        sign_rpm_packages([path], KEYID, 'password',
                          locks_dir_path=str(tmp_path))
    assert run.call_args.kwargs['args'][-1] == path
