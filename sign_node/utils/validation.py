"""
Checks of the sign task fields that end up in file paths, commands and
download requests. A sign task carries values reported by a build node,
so none of them is trusted.
"""

import re
import typing
import urllib.parse

from sign_node.errors import SignError

__all__ = [
    'validate_package_file_name',
    'validate_id',
    'parse_allowed_origins',
    'validate_download_url',
]

# A package file name: letters, digits and the characters RPM and Debian
# versions use ('.', '_', '+', '~', '^', '-'). It must not start with a
# dot or a dash, so it can be neither a hidden file, a relative path
# component nor a command-line option.
_PACKAGE_FILE_NAME_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._+~^-]*$')
_MAX_FILE_NAME_LENGTH = 255
_PACKAGE_EXTENSIONS = {
    'rpm': '.rpm',
    'deb': '.deb',
    'dsc': '.dsc',
}
_ID_RE = re.compile(r'^[0-9]+$')
_DEFAULT_PORTS = {'http': 80, 'https': 443}


def validate_package_file_name(name, package_type: str = 'rpm') -> str:
    """
    Returns ``name`` if it is a plain package file name of the given type.

    Raises
    ------
    SignError
        If the name contains a path separator, whitespace, shell
        metacharacters, starts with a dot or a dash, or has a wrong
        extension.
    """
    if (
        not isinstance(name, str)
        or len(name) > _MAX_FILE_NAME_LENGTH
        or not _PACKAGE_FILE_NAME_RE.match(name)
    ):
        raise SignError(f'Invalid package file name: {name!r}')
    extension = _PACKAGE_EXTENSIONS.get(package_type)
    if extension and not name.endswith(extension):
        raise SignError(
            f'Package file name {name!r} does not end with {extension} '
            f'for a package of the {package_type!r} type'
        )
    return name


def validate_id(value, what: str = 'id') -> str:
    """
    Returns a task or package identifier as a string that is safe to use
    as a single path component.
    """
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise SignError(f'Invalid {what}: {value!r}')
    value = str(value)
    if not _ID_RE.match(value):
        raise SignError(f'Invalid {what}: {value!r}')
    return value


def _origin(url: str) -> typing.Tuple[str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parsed.hostname:
        raise ValueError(f'not an http(s) URL: {url!r}')
    port = parsed.port or _DEFAULT_PORTS[scheme]
    return parsed.hostname.lower(), port


def parse_allowed_origins(
    urls: typing.Iterable[str],
) -> typing.FrozenSet[typing.Tuple[str, int]]:
    """
    Turns http(s) URLs (such as the Pulp host) into the set of
    (hostname, port) pairs packages may be downloaded from. An http URL
    on the default port allows the same host over https as well, where
    a redirect may lead.
    """
    origins = set()
    for url in urls:
        hostname, port = _origin(url)
        origins.add((hostname, port))
        if urllib.parse.urlsplit(url).scheme.lower() == 'http' and port == 80:
            origins.add((hostname, _DEFAULT_PORTS['https']))
    return frozenset(origins)


def validate_download_url(
    url,
    allowed_origins: typing.Collection[typing.Tuple[str, int]],
) -> str:
    """
    Returns ``url`` if it is an http(s) URL on one of the allowed
    (hostname, port) pairs, without credentials in it.
    """
    if not isinstance(url, str):
        raise SignError(f'Invalid download URL: {url!r}')
    parsed = urllib.parse.urlsplit(url)
    try:
        origin = _origin(url)
    except ValueError as err:
        raise SignError(f'Invalid download URL: {err}') from None
    if parsed.username is not None or parsed.password is not None:
        raise SignError(f'Download URL must not contain credentials: {url!r}')
    if origin not in allowed_origins:
        raise SignError(
            f'Download URL {url!r} is not on an allowed host '
            f'({", ".join(sorted(f"{h}:{p}" for h, p in allowed_origins))})'
        )
    return url
