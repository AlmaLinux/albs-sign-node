import pytest

from sign_node.errors import SignError
from sign_node.utils.validation import (
    parse_allowed_origins,
    validate_download_url,
    validate_id,
    validate_package_file_name,
)


@pytest.mark.parametrize(
    'name, package_type',
    [
        ('bash-5.1.8-9.el9.x86_64.rpm', 'rpm'),
        ('bash-5.1.8-9.el9.src.rpm', 'rpm'),
        ('389-ds-base-2.4.5-1.el9.x86_64.rpm', 'rpm'),
        ('libstdc++-devel-11.4.1-3.el9.i686.rpm', 'rpm'),
        ('python3-foo-1.0~rc1-1.el9.noarch.rpm', 'rpm'),
        ('golang-x-1.0^20230101git1234567-1.el10.noarch.rpm', 'rpm'),
        ('_underscore-1-1.noarch.rpm', 'rpm'),
        ('hello_2.10-3+deb12u1_amd64.deb', 'deb'),
        ('hello_2.10-3.dsc', 'dsc'),
    ],
)
def test_valid_package_file_names(name, package_type):
    assert validate_package_file_name(name, package_type) == name


@pytest.mark.parametrize(
    'name',
    [
        '../../etc/cron.d/x.rpm',
        '/etc/passwd.rpm',
        'a/b.rpm',
        'x$(touch pwned).rpm',
        'x;touch pwned;.rpm',
        'x`id`.rpm',
        "x'.rpm",
        'x".rpm',
        'x|id.rpm',
        'x&id.rpm',
        'x>y.rpm',
        'x y.rpm',
        'x\ty.rpm',
        'x\n.rpm',
        '-D.rpm',
        '.hidden.rpm',
        '..rpm',
        'x%{lua:os.exit()}.rpm',
        'x*.rpm',
        '',
        'a' * 252 + '.rpm',
        None,
        123,
    ],
)
def test_invalid_package_file_names(name):
    with pytest.raises(SignError):
        validate_package_file_name(name, 'rpm')


def test_package_file_name_extension():
    with pytest.raises(SignError):
        validate_package_file_name('bash.deb', 'rpm')
    with pytest.raises(SignError):
        validate_package_file_name('bash.rpm', 'deb')
    # an unknown type gets the name check only
    assert validate_package_file_name('bash.tar', 'other') == 'bash.tar'


def test_validate_id():
    assert validate_id(15) == '15'
    assert validate_id('15') == '15'
    for value in ('../1', '1/2', '', '-1', '1 ', 1.5, None, True, '/'):
        with pytest.raises(SignError):
            validate_id(value)


def test_validate_download_url():
    origins = parse_allowed_origins(
        ['http://pulp', 'https://content.example.com:8443/']
    )
    for url in (
        'http://pulp/pulp/content/repo/Packages/b/bash.rpm',
        'http://PULP:80/x.rpm',
        # an http host may redirect to itself over https
        'https://pulp/x.rpm',
        'https://content.example.com:8443/x.rpm',
    ):
        assert validate_download_url(url, origins) == url

    for url in (
        'file:///etc/shadow',
        '/etc/shadow',
        'ftp://pulp/x.rpm',
        'gopher://pulp/x.rpm',
        'http://evil.example.com/x.rpm',
        'http://pulp.evil.example.com/x.rpm',
        'http://pulp:8080/x.rpm',
        'https://pulp:8443/x.rpm',
        'https://content.example.com/x.rpm',
        'http://user:pass@pulp/x.rpm',
        'http://pulp@evil.example.com/x.rpm',
        'http:///x.rpm',
        None,
    ):
        with pytest.raises(SignError):
            validate_download_url(url, origins)


def test_parse_allowed_origins_rejects_non_http():
    with pytest.raises(ValueError):
        parse_allowed_origins(['ftp://pulp'])
    with pytest.raises(ValueError):
        parse_allowed_origins(['pulp'])


def test_https_upgrade_only_from_default_http_port():
    assert parse_allowed_origins(['http://pulp']) == {
        ('pulp', 80),
        ('pulp', 443),
    }
    assert parse_allowed_origins(['http://pulp:24816']) == {('pulp', 24816)}
    assert parse_allowed_origins(['https://pulp']) == {('pulp', 443)}
