import hashlib
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests
import rpm
from pyfakefs.fake_filesystem_unittest import TestCase

import sign_node
from sign_node.config import SignNodeConfig
from sign_node.errors import SignError
from sign_node.signer import REPORT_RETRIES, Signer

REGULAR_FILE_MODE = stat.S_IFREG | 0o644
DIRECTORY_MODE = stat.S_IFDIR | 0o755
SYMLINK_MODE = stat.S_IFLNK | 0o777


@pytest.fixture(autouse=True)
def pulp_session():
    # Signer() logs in to Pulp, keep the tests offline
    with patch('sign_node.uploaders.pulp.PulpSession') as session:
        # authenticate() must return the client it was given
        session.return_value.authenticate.side_effect = lambda client: client
        yield session


class TestSigner(TestCase):

    def setUp(self):
        self.setUpPyfakefs()
        self.config = SignNodeConfig()
        self.signer = Signer(self.config, 'password', None)

    def test__generate_sign_key(self):
        self.fs.create_dir('/task_dir')
        key = '88888BFEEEB938BE'

        gpg = MagicMock()
        gpg.__getitem__.return_value = gpg
        gpg.run.side_effect = gpg.side_effect = (
            (0, '', f'gpg: key {key} marked as ultimately trusted'),
            (
                0,
                'pub   rsa4096 2024-05-12 [C] [expires: 2024-12-12]\n'
                + f'      {key}\n',
                '',
            ),
        )

        key_uid = self.signer._generate_key_uid({
            'user_name': 'user_name',
            'product_name': 'product_name',
            'user_email': 'user_email',
        })
        with patch('sign_node.signer.plumbum.local', new={'gpg': gpg}):
            result = self.signer._generate_sign_key(key_uid, Path('/task_dir'))

        assert result == (key, key)
        assert os.path.exists('/task_dir/gpg-scenario')

    def test__export_key(self):
        self.fs.create_dir('/backup_dir')
        backup_dir = Path('/backup_dir')
        key_fp = '88888BFEEEB938BE'

        gpg = MagicMock()
        gpg.__getitem__.return_value = gpg
        gpg.run.return_value = gpg.return_value = (0, key_fp, '')

        with patch('sign_node.signer.plumbum.local', new={'gpg': gpg}):
            key_file_name = self.signer._export_key(key_fp, backup_dir, True)

        key_file = backup_dir.joinpath(key_file_name)
        assert key_file.exists()
        assert key_file.open().read() == key_fp

    def test_generate_sign_key(self):
        key = '88888BFEEEB938BE'
        gpg = MagicMock()
        gpg.__getitem__.return_value = gpg
        gpg.run.side_effect = gpg.side_effect = (
            (0, '', f'gpg: key {key} marked as ultimately trusted'),
            (
                0,
                'pub   rsa4096 2024-05-12 [C] [expires: 2024-12-12]\n'
                + f'      {key}\n',
                '',
            ),
            (0, key, ''),
            (0, key, ''),
        )

        with (
            patch('sign_node.signer.plumbum.local', new={'gpg': gpg}),
            patch.object(
                sign_node.signer.PulpRpmUploader,
                '_send_file',
                return_value=('file_sha256', 'artifact_href'),
            ),
            patch.object(
                sign_node.signer.Signer,
                '_Signer__call_master',
                return_value={'success': True},
            ),
        ):
            self.signer.generate_sign_key({
                'id': 'task_1',
                'user_name': 'user_name',
                'product_name': 'product_name',
                'user_email': 'user_email',
            })

        work_dir = Path(self.config.working_dir)
        public_key = work_dir.joinpath('gen_key_task_1', f'{key}_public.key')
        private_key = work_dir.joinpath(
            'community_keys_backups', f'{key}_private.key'
        )

        assert public_key.exists()
        assert private_key.exists()
        assert public_key.open().read() == key
        assert private_key.open().read() == key


def make_header(modes, signatures, flags=None):
    if flags is None:
        flags = [0] * len(modes)
    return {
        rpm.RPMTAG_FILEMODES: modes,
        rpm.RPMTAG_FILEFLAGS: flags,
        rpm.RPMTAG_FILESIGNATURES: signatures,
    }


class TestCheckFileSignatures:

    def test_signed_regular_files(self):
        header = make_header(
            [REGULAR_FILE_MODE, REGULAR_FILE_MODE],
            ['aabb', 'ccdd'],
        )
        assert Signer._check_file_signatures(header) is True

    def test_unsigned_regular_file(self):
        header = make_header(
            [REGULAR_FILE_MODE, REGULAR_FILE_MODE],
            ['aabb', ''],
        )
        assert Signer._check_file_signatures(header) is False

    def test_no_signatures_at_all(self):
        header = make_header([REGULAR_FILE_MODE], [])
        assert Signer._check_file_signatures(header) is False
        header = make_header([REGULAR_FILE_MODE], None)
        assert Signer._check_file_signatures(header) is False

    def test_metapackage_without_regular_files(self):
        header = make_header(
            [DIRECTORY_MODE, SYMLINK_MODE],
            [],
        )
        assert Signer._check_file_signatures(header) is True

    def test_empty_package(self):
        header = make_header([], [])
        assert Signer._check_file_signatures(header) is True

    def test_unsigned_ghost_file_is_skipped(self):
        header = make_header(
            [REGULAR_FILE_MODE, REGULAR_FILE_MODE],
            ['aabb', ''],
            flags=[0, rpm.RPMFILE_GHOST],
        )
        assert Signer._check_file_signatures(header) is True


class TestFilesSignatureRequired:

    def make_signer(self, platforms):
        config = SignNodeConfig(
            require_files_signature_platforms=platforms,
        )
        return Signer(config, 'password', None)

    def test_option_not_set(self):
        signer = self.make_signer([])
        task = {'packages': [{'name': 'pkg-1.rpm', 'type': 'rpm'}]}
        assert signer._files_signature_required(task) is False

    def test_platform_listed(self):
        signer = self.make_signer(['AlmaLinux-10'])
        task = {'packages': [
            {
                'name': 'pkg-1.rpm',
                'type': 'rpm',
                'platform_name': 'AlmaLinux-9',
            },
            {
                'name': 'pkg-2.rpm',
                'type': 'rpm',
                'platform_name': 'AlmaLinux-10',
            },
        ]}
        assert signer._files_signature_required(task) is True

    def test_platform_not_listed(self):
        signer = self.make_signer(['AlmaLinux-10'])
        task = {'packages': [
            {
                'name': 'pkg-1.rpm',
                'type': 'rpm',
                'platform_name': 'AlmaLinux-9',
            },
        ]}
        assert signer._files_signature_required(task) is False

    def test_missing_platform_info(self):
        signer = self.make_signer(['AlmaLinux-10'])
        task = {'packages': [{'name': 'pkg-1.rpm', 'type': 'rpm'}]}
        with pytest.raises(SignError, match='no platform information'):
            signer._files_signature_required(task)

    def test_non_rpm_packages_are_ignored(self):
        signer = self.make_signer(['AlmaLinux-10'])
        task = {'packages': [{'name': 'pkg_1.deb', 'type': 'deb'}]}
        assert signer._files_signature_required(task) is False


class TestCheckSignatureFileSignatures(TestCase):

    def setUp(self):
        self.setUpPyfakefs()
        self.config = SignNodeConfig()
        password_db = MagicMock()
        password_db.get_subkeys.return_value = []
        self.signer = Signer(self.config, password_db, None)

    def run_check(self, header, require_file_signature):
        pkg_path = '/pkg/test-package.rpm'
        self.fs.create_file(pkg_path)
        header = dict(header)
        header.setdefault(rpm.RPMTAG_SIGGPG, b'fake-signature')
        ts = MagicMock()
        ts.hdrFromFdno.return_value = header
        pgp_msg = MagicMock()
        signature = MagicMock()
        signature.signer = 'aabbccdd11223344'
        pgp_msg.signatures = [signature]
        with (
            patch('sign_node.signer.rpm.TransactionSet', return_value=ts),
            patch(
                'sign_node.signer.pgpy.PGPMessage.from_blob',
                return_value=pgp_msg,
            ),
        ):
            return self.signer._check_signature(
                [pkg_path],
                'AABBCCDD11223344',
                files_require_signature=(
                    {pkg_path} if require_file_signature else None
                ),
            )

    def test_missing_file_signatures_reported(self):
        header = make_header([REGULAR_FILE_MODE], [])
        errors = self.run_check(header, require_file_signature=True)
        assert len(errors) == 1
        assert 'does not contain file (IMA) signatures' in errors[0]

    def test_present_file_signatures_pass(self):
        header = make_header([REGULAR_FILE_MODE], ['aabb'])
        errors = self.run_check(header, require_file_signature=True)
        assert errors == []

    def test_file_signatures_not_required(self):
        header = make_header([REGULAR_FILE_MODE], [])
        errors = self.run_check(header, require_file_signature=False)
        assert errors == []


class TestSignBuildFilesSignatureGuard(TestCase):
    """
    The guard must fail the sign task *and report the failure*, so it has
    to run inside the '_sign_build' try block.
    """

    def setUp(self):
        self.setUpPyfakefs()
        self.config = SignNodeConfig(
            require_files_signature_platforms=['AlmaLinux-10'],
        )
        self.signer = Signer(self.config, MagicMock(), None)

    @staticmethod
    def make_task(sign_files, platform_name='AlmaLinux-10'):
        package = {
            'id': 1,
            'name': 'pkg-1.el10.x86_64.rpm',
            'type': 'rpm',
            'arch': 'x86_64',
            'download_url': 'http://pulp/pkg-1.el10.x86_64.rpm',
        }
        if platform_name is not None:
            package['platform_name'] = platform_name
        return {
            'id': 6,
            'build_id': 14,
            'keyid': 'AABBCCDD11223344',
            'sign_files': sign_files,
            'packages': [package],
        }

    def run_sign_build(self, task):
        with (
            patch.object(Signer, '_report_signed_build') as report,
            patch.object(
                Signer,
                '_download_package',
                side_effect=RuntimeError('download reached'),
            ) as download,
        ):
            self.signer._sign_build(task)
        assert report.call_count == 1
        task_id, payload = report.call_args[0]
        return task_id, payload, download

    def test_required_platform_without_sign_files_fails_task(self):
        task_id, payload, download = self.run_sign_build(self.make_task(False))

        assert task_id == 6
        assert payload['success'] is False
        assert 'sign_files=false' in payload['error_message']
        assert 'AlmaLinux-10' in payload['error_message']
        download.assert_not_called()

    def test_missing_platform_info_fails_task(self):
        _, payload, download = self.run_sign_build(
            self.make_task(False, platform_name=None)
        )

        assert payload['success'] is False
        assert 'no platform information' in payload['error_message']
        download.assert_not_called()

    def test_unlisted_platform_is_not_blocked(self):
        _, payload, download = self.run_sign_build(
            self.make_task(False, platform_name='AlmaLinux-9')
        )

        assert 'sign_files=false' not in payload['error_message']
        download.assert_called()

    def test_sign_files_enabled_is_not_blocked(self):
        _, payload, download = self.run_sign_build(self.make_task(True))

        assert 'sign_files=false' not in payload['error_message']
        download.assert_called()


class TestReportSignedBuild(TestCase):
    """
    A report is retried because a lost one leaves the task in progress
    on the master forever, and the master only queues its processing.
    """

    def setUp(self):
        self.setUpPyfakefs()
        self.signer = Signer(SignNodeConfig(), 'password', None)

    @staticmethod
    def http_error(status):
        response = MagicMock(status_code=status)
        return requests.HTTPError(response=response)

    def report(self, *responses):
        with (
            patch.object(
                Signer, '_Signer__call_master', side_effect=responses
            ) as self.call_master,
            patch('sign_node.signer.time.sleep') as self.sleep,
        ):
            self.signer._report_signed_build(6, {'success': True})

    def test_retried_after_timeout_and_server_error(self):
        self.report(
            requests.ReadTimeout('Read timed out'),
            requests.ConnectionError('Connection refused'),
            self.http_error(503),
            {'success': True},
        )
        assert self.call_master.call_count == 4
        assert [c.args[0] for c in self.sleep.call_args_list] == [30, 60, 90]

    def test_not_retried_on_client_error(self):
        with self.assertRaises(requests.HTTPError):
            self.report(self.http_error(400), {'success': True})
        assert self.call_master.call_count == 1

    def test_gives_up_after_retries(self):
        errors = [requests.ReadTimeout('Read timed out')] * (REPORT_RETRIES + 2)
        with self.assertRaises(requests.ReadTimeout):
            self.report(*errors)
        assert self.call_master.call_count == REPORT_RETRIES + 1


class TestDownloadPackage(TestCase):
    """
    The package name, id and download URL come from a build node, they
    must not let a task write outside of the task directory or make the
    node fetch something other than a package from Pulp.
    """

    def setUp(self):
        self.setUpPyfakefs()
        self.fs.create_dir('/work/rpms')
        self.signer = Signer(SignNodeConfig(), MagicMock(), None)

    @staticmethod
    def package(**fields):
        package = {
            'id': 7,
            'name': 'bash-5.1.8-9.el9.x86_64.rpm',
            'type': 'rpm',
            'download_url': 'http://pulp/pulp/content/r/Packages/b/bash.rpm',
        }
        package.update(fields)
        return package

    def download(self, package, body=b'package'):
        def fake_download(url, dst, url_validator):
            url_validator(url)
            with open(dst, 'wb') as fd:
                fd.write(body)
            return dst

        with patch(
            'sign_node.signer.download_http_file_checked',
            side_effect=fake_download,
        ) as download:
            path = self.signer._download_package('/work/rpms', package)
        return path, download

    def assert_refused(self, package):
        with patch('sign_node.signer.download_http_file_checked') as download:
            with self.assertRaises(SignError):
                self.signer._download_package('/work/rpms', package)
        download.assert_not_called()

    def test_download(self):
        path, download = self.download(self.package())
        assert path == '/work/rpms/7/bash-5.1.8-9.el9.x86_64.rpm'
        assert download.call_args.args == (
            'http://pulp/pulp/content/r/Packages/b/bash.rpm',
            path,
        )

    def test_bad_names_are_refused(self):
        for name in (
            '../../../etc/cron.d/x.rpm',
            '/etc/cron.d/x.rpm',
            'x$(touch pwned).rpm',
            'x;touch pwned;.rpm',
            '-D.rpm',
            '.x.rpm',
            'x y.rpm',
            'x.sh',
        ):
            self.assert_refused(self.package(name=name))
        assert os.listdir('/work/rpms') == []

    def test_bad_ids_are_refused(self):
        for package_id in ('../..', '/tmp', '1/../2', None):
            self.assert_refused(self.package(id=package_id))

    def test_bad_urls_are_refused(self):
        for url in (
            'file:///etc/shadow',
            '/etc/shadow',
            'ftp://pulp/x.rpm',
            'http://evil.example.com/x.rpm',
            'http://user:pass@pulp/x.rpm',
        ):
            self.assert_refused(self.package(download_url=url))

    def test_symbolic_links_are_refused(self):
        # a package dir that resolves elsewhere is not written to
        self.fs.create_dir('/elsewhere')
        self.fs.create_symlink('/work/rpms/7', '/elsewhere')
        self.assert_refused(self.package(id=7))
        # neither is a package file that is a link
        self.fs.create_dir('/work/rpms/8')
        self.fs.create_symlink(
            '/work/rpms/8/bash-5.1.8-9.el9.x86_64.rpm', '/etc/passwd'
        )
        self.assert_refused(self.package(id=8))

    def test_extra_download_origin(self):
        signer = Signer(
            SignNodeConfig(
                allowed_download_origins=['https://content.example.com'],
            ),
            MagicMock(),
            None,
        )
        self.signer = signer
        self.download(
            self.package(download_url='https://content.example.com/x.rpm')
        )
        self.download(self.package(id=8))
        self.assert_refused(
            self.package(id=9, download_url='https://evil.example.com/x.rpm')
        )

    def test_checksum(self):
        sha256 = hashlib.sha256(b'package').hexdigest()
        self.download(self.package(checksum=sha256))
        self.download(self.package(id=8, checksum=sha256.upper()))
        self.download(
            self.package(id=9, checksum=sha256, checksum_type='SHA256')
        )

    def test_checksum_mismatch(self):
        sha256 = hashlib.sha256(b'other').hexdigest()
        with self.assertRaises(SignError):
            self.download(self.package(checksum=sha256))
        # the file that failed the check is not kept
        assert os.listdir('/work/rpms/7') == []

        with self.assertRaises(SignError):
            self.download(self.package(id=8, checksum=sha256,
                                       checksum_type='md5'))


class TestVerifyCasHash(TestCase):

    def setUp(self):
        self.setUpPyfakefs()
        self.fs.create_file('/work/a.rpm', contents=b'package')
        config = SignNodeConfig(
            immudb_username='user', immudb_password='password'
        )
        with patch('sign_node.signer.Codenotary') as codenotary:
            self.signer = Signer(config, MagicMock(), None)
        self.notary = codenotary.return_value

    def verify(self, cas_hash, notarized):
        self.notary.verify_artifact.return_value = notarized
        package = {'id': 1, 'name': 'a.rpm', 'cas_hash': cas_hash}
        return self.signer._verify_cas_hash(package, '/work/a.rpm')

    def test_matching_hash(self):
        record = {'value': {'Hash': 'abc123'}, 'verified': True}
        assert self.verify('abc123', record) is record
        self.notary.verify_artifact.assert_called_once_with('/work/a.rpm')

    def test_missing_hash(self):
        for cas_hash in (None, '', 123):
            with self.assertRaises(SignError):
                self.verify(cas_hash, {'value': {'Hash': 'abc123'}})

    def test_not_notarized(self):
        with self.assertRaises(SignError):
            self.verify('abc123', {})

    def test_other_hash(self):
        # the file is notarized, but it is not the one the task names
        for record in (
            {'value': {'Hash': 'def456'}},
            {'value': {}},
            {'value': None},
        ):
            with self.assertRaises(SignError):
                self.verify('abc123', record)

    def test_sign_build_checks_every_package(self):
        self.notary.verify_artifact.return_value = {
            'value': {'Hash': 'def456'}
        }
        task = {
            'id': 6,
            'build_id': 14,
            'keyid': 'AABBCCDD11223344',
            'packages': [{
                'id': 1,
                'name': 'a.rpm',
                'type': 'rpm',
                'cas_hash': 'abc123',
                'download_url': 'http://pulp/a.rpm',
            }],
        }
        with (
            patch.object(Signer, '_report_signed_build') as report,
            patch.object(
                Signer, '_download_package', return_value='/work/a.rpm'
            ),
            patch('sign_node.signer.sign_rpm_packages') as sign,
        ):
            self.signer._sign_build(task)
        payload = report.call_args.args[1]
        assert payload['success'] is False
        assert 'does not match its CAS hash' in payload['error_message']
        sign.assert_not_called()


class TestSignBuildTaskId(TestCase):

    def setUp(self):
        self.setUpPyfakefs()
        self.signer = Signer(SignNodeConfig(), MagicMock(), None)

    def test_bad_task_id(self):
        # the task directory is removed at the end, it must stay in place
        task = {
            'id': '../..',
            'build_id': 14,
            'keyid': 'AABBCCDD11223344',
            'packages': [],
        }
        with (
            patch.object(Signer, '_report_signed_build') as report,
            patch('sign_node.signer.shutil.rmtree') as rmtree,
        ):
            with self.assertRaises(SignError):
                self.signer._sign_build(task)
        rmtree.assert_not_called()
        report.assert_not_called()


def test_bad_download_origin_config():
    from sign_node.errors import ConfigurationError

    for options in (
        {'pulp_host': 'pulp.internal:24817'},
        {'allowed_download_origins': ['content.example.com']},
    ):
        with pytest.raises(ConfigurationError):
            Signer(SignNodeConfig(**options), MagicMock(), None)
