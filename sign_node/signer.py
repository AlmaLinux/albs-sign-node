# -*- mode:python; coding:utf-8; -*-
# author: Eugene Zamriy <ezamriy@cloudlinux.com>
# created: 2018-03-31


import enum
import os
import logging
import stat
import pprint
import shutil
import glob
import time
import traceback
import typing
import urllib.parse
from concurrent.futures import (
    ThreadPoolExecutor,
    as_completed,
)
from datetime import datetime
from pathlib import Path

from urllib3 import Retry

import requests
import requests.adapters
import plumbum
import rpm
import pgpy

from sign_node.config import (
    GPG_SCENARIO_TEMPLATE,
    COMMUNITY_KEY_SUFFIX,
)
from sign_node.errors import ConfigurationError, SignError
from sign_node.utils.file_utils import (
    download_http_file_checked,
    hash_file,
    safe_mkdir,
)
from sign_node.utils.codenotary import Codenotary
from sign_node.utils.validation import (
    parse_allowed_origins,
    validate_download_url,
    validate_id,
    validate_package_file_name,
)
from sign_node.uploaders.pulp import PulpRpmUploader
from sign_node.package_sign import sign_rpm_packages


__all__ = ['Signer']


class SignStatusEnum(enum.IntEnum):
    SUCCESS = 1
    READ_ERROR = 2
    NO_SIGNATURE = 3
    WRONG_SIGNATURE = 4
    NO_FILE_SIGNATURE = 5

# Attempts to report a finished task to the master, the delay grows
# with every one of them
REPORT_RETRIES = 5
REPORT_RETRY_DELAY = 30  # seconds


class Signer(object):
    def __init__(self, config, password_db, gpg):
        self.__config = config
        self.__password_db = password_db
        self.__gpg = gpg
        self.__pulp_uploader = PulpRpmUploader(
            self.__config.pulp_host,
            self.__config.pulp_user,
            self.__config.pulp_password,
            self.__config.pulp_chunk_size,
            requests_timeout=self.__config.pulp_timeout,
            upload_retries=self.__config.pulp_upload_retries,
            chunk_workers=self.__config.pulp_chunk_workers,
        )
        self.__working_dir_path = Path(self.__config.working_dir)
        self.__download_credentials = {
            'login': config.node_id,
            'password': config.jwt_token,
        }
        if config.development_mode:
            self.__download_credentials['no_ssl_verify'] = True
        # Packages are downloaded from Pulp only, a task cannot make the
        # node fetch an arbitrary URL or a local file
        try:
            self.__allowed_download_origins = parse_allowed_origins(
                [self.__config.pulp_host]
                + list(self.__config.allowed_download_origins or [])
            )
        except ValueError as err:
            raise ConfigurationError(
                f"'pulp_host' and 'allowed_download_origins' must be "
                f"http(s) URLs: {err}"
            ) from None
        self.__notar_enabled = self.__config.codenotary_enabled
        if self.__notar_enabled:
            self.__notary = Codenotary(
                immudb_username=self.__config.immudb_username,
                immudb_password=self.__config.immudb_password,
                immudb_database=self.__config.immudb_database,
                immudb_address=self.__config.immudb_address,
                immudb_public_key_file=self.__config.immudb_public_key_file,
            )
        self.__session = self.__generate_request_session()

    def __generate_request_session(self):
        retry_strategy = Retry(
            total=10,
            backoff_factor=1,
            raise_on_status=True,
        )
        adapter = requests.adapters.HTTPAdapter(
            max_retries=retry_strategy)
        session = requests.Session()
        session.headers.update({
            'Authorization': f'Bearer {self.__config.jwt_token}',
        })
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        return session

    @staticmethod
    def _generate_key_uid(task: typing.Dict):
        return (
            f"{task['user_name']}/{task['product_name']} "
            f"{COMMUNITY_KEY_SUFFIX} <{task['user_email']}>"
        )

    def report_signed_build_error(self, task: typing.Dict, msg: str):
        response_payload = {
            'build_id': task['build_id'],
            'success': False,
            'error_message': msg,
        }
        self._report_signed_build(task['id'], response_payload)

    def report_generate_sign_key_error(self, task: typing.Dict, msg: str):
        sign_key_name = self._generate_key_uid(task)
        response_payload = {
            'key_name': sign_key_name,
            'success': False,
            'error_message': msg,
        }
        self._report_generated_sign_key(
            task['id'],
            response_payload
        )

    def sign_loop(self):
        while True:
            sign_task = None
            gen_sign_key_task = None
            try:
                sign_task = self._request_sign_task()
                gen_sign_key_task = self._request_gen_sign_key_task()
            except Exception as err:
                logging.exception(
                    'Can\'t receive new task from web server because "%s"',
                    err,
                )
            if not sign_task and not gen_sign_key_task:
                logging.debug('There is no task to process')
                time.sleep(30)
                continue
            for task, processing_method, report_error_method in (
                (
                        sign_task,
                        self._sign_build,
                        self.report_signed_build_error,
                ),
                (
                        gen_sign_key_task,
                        self.generate_sign_key,
                        self.report_generate_sign_key_error,
                ),
            ):
                if not task:
                    continue
                logging.info(
                    'Processing the following task:\n%s',
                    pprint.pformat(task)
                )
                task_id = task['id']
                try:
                    processing_method(task)
                    logging.info('The task "%s" is processed', task_id)
                except Exception as err:
                    logging.exception(
                        'Can\'t process task from web server because "%s"',
                        err,
                    )
                    msg = (
                        f'Processing failed: {err}.\n'
                        f'Traceback: {traceback.format_exc()}'
                    )
                    try:
                        report_error_method(
                            task=task,
                            msg=msg
                        )
                    except requests.RequestException as err:
                        logging.exception(
                            'Wrong answer from a web server: "%s"',
                            err,
                        )

    @staticmethod
    def _check_file_signatures(header) -> bool:
        """
        Checks that every regular packaged file in an RPM header carries
        a file (IMA) signature. Returns True for packages that have no
        regular files to sign (e.g. metapackages containing only
        directories or symlinks).
        """
        modes = header[rpm.RPMTAG_FILEMODES] or []
        flags = header[rpm.RPMTAG_FILEFLAGS] or []
        signatures = header[rpm.RPMTAG_FILESIGNATURES] or []
        for idx, mode in enumerate(modes):
            if not stat.S_ISREG(mode):
                continue
            # %ghost files have no payload content, nothing to sign
            if idx < len(flags) and flags[idx] & rpm.RPMFILE_GHOST:
                continue
            if idx >= len(signatures) or not signatures[idx]:
                return False
        return True

    def _files_signature_required(self, task: typing.Dict) -> bool:
        """
        Checks whether the task packages must carry file (IMA) signatures
        according to the 'require_files_signature_platforms' config option.

        Raises
        ------
        SignError
            If the option is set but the task payload carries no platform
            information (the web server is too old to provide it).
        """
        required_platforms = (
            self.__config.require_files_signature_platforms or []
        )
        if not required_platforms:
            return False
        rpm_packages = [
            pkg for pkg in task['packages']
            if pkg.get('type', 'rpm') == 'rpm'
        ]
        missing = [
            pkg['name'] for pkg in rpm_packages
            if not pkg.get('platform_name')
        ]
        if missing:
            raise SignError(
                'require_files_signature_platforms is enabled, but the sign '
                'task payload carries no platform information for the '
                'following packages (is the web server up to date?): '
                '{}'.format(', '.join(missing))
            )
        return any(
            pkg['platform_name'] in required_platforms
            for pkg in rpm_packages
        )

    def _check_signature(self, files, key_id, files_require_signature=None):
        errors = []
        key_id_lower = key_id.lower()
        files_require_signature = files_require_signature or frozenset()
        ts = rpm.TransactionSet()
        ts.setVSFlags(rpm._RPMVSF_NOSIGNATURES)
        subkeys = [i.lower() for i in self.__password_db.get_subkeys(key_id)]

        def check(pkg_path: str) -> typing.Tuple[SignStatusEnum, str]:
            if not os.path.exists(pkg_path):
                return SignStatusEnum.READ_ERROR, ''

            with open(pkg_path, 'rb') as fd:
                header = ts.hdrFromFdno(fd)
                signature = header[rpm.RPMTAG_SIGGPG]
                if not signature:
                    signature = header[rpm.RPMTAG_SIGPGP]
                if not signature:
                    return SignStatusEnum.NO_SIGNATURE, ''
                if (
                    pkg_path in files_require_signature
                    and not self._check_file_signatures(header)
                ):
                    return SignStatusEnum.NO_FILE_SIGNATURE, ''

            pgp_msg = pgpy.PGPMessage.from_blob(signature)
            sig = ''
            for signature in pgp_msg.signatures:
                sig = signature.signer.lower()
                if sig == key_id_lower:
                    return SignStatusEnum.SUCCESS, ''
                if subkeys and sig in subkeys:
                    return SignStatusEnum.SUCCESS, ''

            return SignStatusEnum.WRONG_SIGNATURE, sig

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {}
            for file_ in files:
                futures[executor.submit(check, file_)] = file_

            for future in as_completed(futures):
                pkg_path = futures[future]
                result, signature = future.result()
                if result == SignStatusEnum.READ_ERROR:
                    errors.append(f'Cannot read file {pkg_path}')
                elif result == SignStatusEnum.NO_SIGNATURE:
                    errors.append(f'Package {pkg_path} is not signed')
                elif result == SignStatusEnum.WRONG_SIGNATURE:
                    errors.append(f'Package {pkg_path} is signed '
                                  f'with the wrong key: {signature}')
                elif result == SignStatusEnum.NO_FILE_SIGNATURE:
                    errors.append(f'Package {pkg_path} does not contain '
                                  f'file (IMA) signatures')

        return errors

    @staticmethod
    def timedelta_seconds(start_time: datetime, finish_time: datetime) -> int:
        return int((finish_time - start_time).total_seconds())

    @staticmethod
    def _write_file_content(path: Path, content, mode='w'):
        with path.open(mode=mode) as fd:
            fd.write(content)

    @staticmethod
    def _extract_key_fingerprint(keyid: str) -> str:
        fingerprint_cmd = plumbum.local['gpg'][
            '-k',
            keyid,
        ]
        _, stdout, _ = fingerprint_cmd.run()
        # the sample of GPG output
        # [root@almalinux_8_x86_64 /]# gpg -k packager@almalinux.org
        # pub   rsa4096 2021-01-12 [C] [expires: 2024-01-12]
        #       5E9B8F5617B5066CE92057C3488FCF7C3ABB34F8
        # uid           [ unknown] AlmaLinux <packager@almalinux.org>
        # sub   rsa3072 2021-01-12 [S] [expires: 2024-01-12]
        #
        # [root@almalinux_8_x86_64 /]#
        # the second line is a full key fingerprint
        key_fingerprint = stdout.split('\n')[1].strip()
        return key_fingerprint

    def _export_key(
            self,
            fingerprint: str,
            backup_dir: Path,
            is_public_key: bool,
    ) -> str:
        key_type = 'public' if is_public_key else 'private'
        key_file_name = f'{fingerprint}_{key_type}.key'
        key_path = backup_dir.joinpath(key_file_name)
        export_key_cmd = plumbum.local['gpg'][
            '-a',
            '--batch',
            '--export' if is_public_key else '--export-secret-keys',
            fingerprint,
        ]
        logging.info(
            'Export %s PGP key for fingerprint: %s',
            key_type,
            fingerprint,
        )
        _, stdout, _ = export_key_cmd.run()
        self._write_file_content(
            path=key_path,
            content=stdout,
        )
        return key_file_name

    def _generate_sign_key(
            self,
            sign_key_uid: str,
            task_dir: Path,
    ) -> typing.Tuple[str, str]:
        gpg_scenario = GPG_SCENARIO_TEMPLATE.format(sign_key_uid=sign_key_uid)
        scenario_path = task_dir.joinpath('gpg-scenario')
        self._write_file_content(
            path=scenario_path,
            content=gpg_scenario,
        )
        generate_sign_key_cmd = plumbum.local['gpg'][
            '--batch',
            '--gen-key',
            scenario_path,
        ]
        logging.info('Generate PGP key for UID: %s', sign_key_uid)
        _, _, stderr = generate_sign_key_cmd.run()
        # the needed string looks like
        # 'gpg: key 29237BFE7EBF38BE marked as ultimately trusted'
        keyid = stderr.split('\n')[0].split('gpg: key ')[1].split(' ')[0]
        fingerprint = self._extract_key_fingerprint(keyid=keyid)
        return keyid, fingerprint

    def generate_sign_key(self, task):
        task_id = task['id']
        sign_key_uid = self._generate_key_uid(task)
        task_dir = self.__working_dir_path.joinpath(f'gen_key_{task_id}')
        backup_dir = self.__working_dir_path.joinpath('community_keys_backups')
        task_dir.mkdir(parents=True, exist_ok=True)
        backup_dir.mkdir(parents=True, exist_ok=True)

        key_id, fingerprint = self._generate_sign_key(
            sign_key_uid=sign_key_uid,
            task_dir=task_dir,
        )
        public_key_file_name = self._export_key(
            fingerprint=fingerprint,
            backup_dir=task_dir,
            is_public_key=True,
        )
        self._export_key(
            fingerprint=fingerprint,
            backup_dir=backup_dir,
            is_public_key=False,
        )
        public_key_file_path = task_dir.joinpath(public_key_file_name)
        logging.info(
            'Upload public PGP key for UID "%s" to Pulp',
            sign_key_uid,
        )
        self.__pulp_uploader.reset_connections()
        artifact = self.__pulp_uploader.upload_single_file(
            filename=str(public_key_file_path),
            artifact_type='public_pgp_key',
        )
        response_payload = {
            'success': True,
            'error_message': '',
            'sign_key_href': artifact.href,
            'key_name': sign_key_uid,
            'key_id': key_id,
            'fingerprint': fingerprint,
            'file_name': public_key_file_name,
        }
        logging.info(
            'Response payload "%s"',
            response_payload,
        )
        self._report_generated_sign_key(
            task_id=task_id,
            response_payload=response_payload,
        )

    def _sign_build(self, task):
        """
        Signs packages from the specified task and uploads them to the server.

        Parameters
        ----------
        task : dict
            Sign task.
        """

        pkg_verification_mapping = {}

        def download_package(pkg: dict):
            package_type = pkg.get('type', 'rpm')
            if package_type in ('deb', 'dsc'):
                download_dir = debs_dir
            else:
                download_dir = rpms_dir
            pkg_path = self._download_package(download_dir, pkg)
            if self.__notar_enabled:
                pkg_verification_mapping[pkg_path] = self._verify_cas_hash(
                    pkg, pkg_path
                )
            return pkg, (pkg['id'], pkg['name'], pkg_path)

        stats = {'sign_task_start_time': str(datetime.utcnow())}
        # the task id names a directory that is removed afterwards
        task_dir = self.__working_dir_path.joinpath(
            validate_id(task['id'], 'task id')
        )
        pgp_keyid = task['keyid']
        require_files_platforms = set(
            self.__config.require_files_signature_platforms or []
        )
        sign_files = task.get('sign_files', False)
        pgp_key_password = self.__password_db.get_password(pgp_keyid)
        fingerprint = self.__password_db.get_fingerprint(pgp_keyid)
        rpms_dir = task_dir.joinpath('rpms')
        debs_dir = task_dir.joinpath('debs')
        downloaded = []
        has_rpms = False
        response_payload = {'build_id': task['build_id'], 'success': True}
        packages = {}
        start_time = datetime.utcnow()

        # Detect if there are some RPMs in the payload
        for package in task['packages']:
            package_type = package.get('type', 'rpm')
            if package_type == 'rpm':
                has_rpms = True
                break

        try:
            # A task for a platform that requires file signatures must have
            # been created with 'sign_files' enabled, otherwise it would
            # silently produce packages without them. Checked inside the
            # 'try' block so the failure is reported back to the web server
            # instead of leaving the task in the 'in progress' state.
            if self._files_signature_required(task) and not sign_files:
                matched = sorted({
                    pkg['platform_name'] for pkg in task['packages']
                    if pkg.get('type', 'rpm') == 'rpm'
                    and pkg.get('platform_name') in require_files_platforms
                })
                raise SignError(
                    f'Task {task["id"]}: platform(s) {", ".join(matched)} '
                    f'require file (IMA) signatures, but the sign task was '
                    f'created with sign_files=false'
                )
            with ThreadPoolExecutor(max_workers=4) as executor:
                futures = [executor.submit(download_package, package)
                           for package in task['packages']]
                for future in as_completed(futures):
                    package, downloaded_info = future.result()
                    # Preparing the payload for returning to web server
                    signed_package = package.copy()
                    signed_package['fingerprint'] = fingerprint
                    signed_package.pop('download_url')
                    packages[package['id']] = signed_package
                    downloaded.append(downloaded_info)

            finish_time = datetime.utcnow()
            stats['download_packages_time'] = self.timedelta_seconds(
                start_time, finish_time)
            start_time = datetime.utcnow()
            if has_rpms:
                sign_rpm_packages(
                    glob.glob(os.path.join(rpms_dir, '*/*.rpm')),
                    pgp_keyid,
                    pgp_key_password,
                    sign_files=sign_files,
                    sign_files_cert_path=self.__config.files_sign_cert_path,
                    locks_dir_path=self.__config.locks_dir_path,
                    yubikey_keyids=self.__config.yubikey_keyids,
                    key_workers=self.__config.sign_key_workers,
                    prepare_workers=self.__config.sign_prepare_workers,
                    retries=self.__config.sign_retries,
                )
            finish_time = datetime.utcnow()
            stats['sign_packages_time'] = self.timedelta_seconds(
                start_time, finish_time)
            start_time = datetime.utcnow()
            # upload signed packages and report the task completion
            # Sort files for parallel and sequential upload by their size
            files_to_upload = set()
            parallel_upload_files = {}
            sequential_upload_files = {}
            packages_hrefs = {}
            files_to_check = list()
            files_require_signature = set()
            checked_paths_by_sha = {}

            def notarize_package(package_id, file_name, package_path):
                old_meta = pkg_verification_mapping.get(package_path)
                if self.__notar_enabled and old_meta is not None:
                    cas_hash = self.__notary.notarize_artifact(
                        package_path, old_meta
                    )
                    packages[package_id]['cas_hash'] = cas_hash
                    if cas_hash:
                        # the notarized hash is the file's sha256 already
                        return package_id, file_name, package_path, cas_hash
                sha256 = hash_file(package_path, hash_type='sha256')
                return package_id, file_name, package_path, sha256

            # Every immudb call is a handful of round trips, run them in
            # parallel; each thread uses its own immudb client
            with ThreadPoolExecutor(
                max_workers=self.__config.notarization_workers
            ) as executor:
                notarized = list(executor.map(
                    lambda item: notarize_package(*item), downloaded
                ))
            for package_id, file_name, package_path, sha256 in notarized:
                if sha256 not in files_to_upload:
                    if (os.stat(package_path).st_size <=
                            self.__config.parallel_upload_file_size):
                        parallel_upload_files[sha256] = (
                            package_id, file_name, package_path)
                    else:
                        sequential_upload_files[sha256] = (
                            package_id, file_name, package_path)
                    files_to_upload.add(sha256)
                    files_to_check.append(package_path)
                    checked_paths_by_sha[sha256] = package_path
                packages[package_id]['sha256'] = sha256
                pkg_info = packages[package_id]
                if (pkg_info.get('type', 'rpm') == 'rpm'
                        and pkg_info.get('platform_name')
                        in require_files_platforms):
                    files_require_signature.add(checked_paths_by_sha[sha256])

            finish_time = datetime.utcnow()
            stats['notarization_packages_time'] = self.timedelta_seconds(
                start_time, finish_time)
            start_time = datetime.utcnow()

            sign_errors = self._check_signature(
                files_to_check,
                pgp_keyid,
                files_require_signature=files_require_signature,
            )
            finish_time = datetime.utcnow()
            stats['signature_check_packages_time'] = self.timedelta_seconds(
                start_time, finish_time)
            if sign_errors:
                error_message = 'Errors during checking packages ' \
                                'signatures: \n{}'.format('\n'.join(sign_errors))
                logging.error(error_message)
                raise SignError(error_message)

            start_time = datetime.utcnow()
            # The connections have been idle since the previous task
            self.__pulp_uploader.reset_connections()
            with ThreadPoolExecutor(max_workers=4) as executor:
                futures = {
                    executor.submit(
                        self._upload_artifact, package_path): package_id
                    for package_id, file_name, package_path
                    in parallel_upload_files.values()
                }
                for future in as_completed(futures):
                    result = future.result()
                    package_id = futures[future]
                    package_name = packages[package_id]['name']
                    packages[package_id]['href'] = result.href
                    packages_hrefs[package_name] = result.href
            for p_id, file_name, pkg_path in sequential_upload_files.values():
                uploaded = self._upload_artifact(pkg_path)
                packages[p_id]['href'] = uploaded.href
                packages_hrefs[file_name] = uploaded.href
            # Fill href for packages of the same architecture
            for id_, package in packages.items():
                if not package.get('href'):
                    packages[id_]['href'] = packages_hrefs[package['name']]
            response_payload['packages'] = list(packages.values())
            finish_time = datetime.utcnow()
            stats['upload_packages_time'] = self.timedelta_seconds(
                start_time, finish_time)
            response_payload['stats'] = stats
        except Exception:
            error_message = traceback.format_exc()
            response_payload['success'] = False
            response_payload['error_message'] = error_message
        finally:
            logging.info('Response payload:')
            logging.info(response_payload)
            self._report_signed_build(task['id'], response_payload)
            if os.path.exists(task_dir):
                shutil.rmtree(task_dir)
            # Explicit deletion to avoid memory leaks
            del pkg_verification_mapping

    def _report_signed_build(self, task_id, response_payload):
        """
        Reports a build sign completion to the master.

        Parameters
        ----------
        task_id : str
            Sign task identifier.
        """
        # The master only queues the processing of a report, so repeating
        # it is harmless, while a lost one leaves the task in progress
        # forever. Other calls to the master are not retried: claiming a
        # task or completing a key generation twice is not harmless.
        for attempt in range(1, REPORT_RETRIES + 2):
            try:
                response = self.__call_master(f'{task_id}/complete',
                                              **response_payload)
                break
            except requests.RequestException as err:
                status = getattr(err.response, 'status_code', None)
                if (status and status < 500) or attempt > REPORT_RETRIES:
                    raise
                delay = REPORT_RETRY_DELAY * attempt
                logging.warning(
                    'Cannot report task %s (attempt %d of %d), '
                    'retrying in %d s: %s',
                    task_id, attempt, REPORT_RETRIES + 1, delay, err,
                )
                time.sleep(delay)
        if not response['success']:
            raise Exception(
                'Server side error: {0}'.format(
                    response.get('error', 'unknown')
                )
            )

    def _report_generated_sign_key(self, task_id, response_payload):
        """
        Reports generating of a sign key completion to the master.

        Parameters
        ----------
        task_id : str
            Generating sign key task identifier.
        """
        response = self.__call_master(
            f'community/{task_id}/complete',
            **response_payload
        )
        if not response and 'success' not in response and not response['success']:
            raise Exception(
                'Server side error: {0}'.format(
                    response.get('error', 'unknown')
                )
            )

    def _upload_artifact(self, file_path):
        artifacts_dir = os.path.dirname(file_path)
        logging.info('Artifacts dir: %s', artifacts_dir)
        logging.info(
            'Uploading %s signed package', os.path.basename(file_path)
        )
        return self.__pulp_uploader.upload_single_file(file_path)

    def _verify_cas_hash(self, package: dict, package_path: str) -> dict:
        """
        Checks that the downloaded file is the one the task names by its
        CAS hash, and that it is notarized. Returns the notarization record.

        Raises
        ------
        SignError
            If the task carries no CAS hash, the file is not notarized or
            the notarized hash differs from the task's one.
        """
        cas_hash = package.get('cas_hash')
        if not cas_hash or not isinstance(cas_hash, str):
            raise SignError(
                f'Package {package["name"]} has no CAS hash, it cannot be '
                f'verified'
            )
        verification = self.__notary.verify_artifact(package_path)
        if not verification:
            raise SignError(f'Package {package} cannot be verified')
        notarized_hash = (verification.get('value') or {}).get('Hash')
        if (
            not isinstance(notarized_hash, str)
            or notarized_hash.lower() != cas_hash.lower()
        ):
            raise SignError(
                f'Package {package["name"]} does not match its CAS hash: '
                f'expected {cas_hash}, notarized {notarized_hash}'
            )
        return verification

    @staticmethod
    def _verify_checksum(package: dict, package_path: str):
        """
        Checks the downloaded file against the checksum in the task, when
        the task carries one.

        Raises
        ------
        SignError
            If the checksum type is not supported or the checksum differs.
        """
        expected = package.get('checksum')
        if not expected:
            return
        checksum_type = str(package.get('checksum_type') or 'sha256').lower()
        if checksum_type != 'sha256' or not isinstance(expected, str):
            raise SignError(
                f'Unsupported checksum for package {package["name"]}: '
                f'{checksum_type}'
            )
        actual = hash_file(package_path, hash_type='sha256')
        if actual != expected.lower():
            raise SignError(
                f'Checksum does not match for package {package["name"]}: '
                f'expected {expected}, got {actual}'
            )

    def _download_package(self, download_dir, package, try_count=3):
        """
        Downloads the specified package from the Build System server and checks
        the download file checksum.

        Parameters
        ----------
        download_dir : str
            Download directory base path.
        package : dict
            Package information.
        try_count : int, optional
            The number of download tries before aborting.

        Returns
        -------
        str
            Downloaded file path.

        Raises
        ------
        SignError
            If the package name, id or download URL is not acceptable.
        Exception
            If the package download is failed or its checksum differs.
        """
        package_name = validate_package_file_name(
            package['name'], package.get('type', 'rpm')
        )
        package_id = validate_id(package['id'], 'package id')
        package_dir = os.path.join(download_dir, package_id)

        def check_url(url):
            return validate_download_url(url, self.__allowed_download_origins)

        download_url = check_url(package['download_url'])
        safe_mkdir(package_dir)
        package_path = os.path.join(package_dir, package_name)
        # nothing on the way, a symbolic link included, may lead elsewhere
        expected_path = os.path.join(
            os.path.realpath(download_dir), package_id, package_name
        )
        if os.path.realpath(package_path) != expected_path:
            raise SignError(
                f'Package path {package_path} is outside of {download_dir}'
            )
        last_exc = None
        for i in range(1, try_count + 1):
            logging.debug('Downloading %s %d/%d', download_url, i, try_count)
            try:
                download_http_file_checked(
                    download_url, package_path, url_validator=check_url
                )
                self._verify_checksum(package, package_path)
                return package_path
            except SignError:
                # a refused URL or a wrong checksum will not change
                if os.path.exists(package_path):
                    os.unlink(package_path)
                raise
            except Exception as e:
                last_exc = e
                logging.error(
                    'Cannot download %s: %s.\nTraceback:\n%s',
                    download_url, str(e), traceback.format_exc()
                )
        raise last_exc

    def _request_sign_task(self) -> typing.Dict:
        """
        Requests a new signing task from the master.

        Returns
        -------
        dict or None
            Task to process or None if master didn't return a task.
        """
        pgp_keyids = list(self.__password_db.key_ids.keys())
        response = self.__call_master(
            'get_sign_task', key_ids=pgp_keyids
        )
        return response

    def _request_gen_sign_key_task(self) -> typing.Dict:
        """
        Requests a new generating sign key task from the master

        Returns
        -------
        dict or None
            Task to process or None if master didn't return a task.
        """
        response = self.__call_master('community/get_gen_sign_key_task')
        return response

    def __call_master(self, endpoint, **parameters):
        full_url = urllib.parse.urljoin(
            self.__config.master_url, f'sign-tasks/{endpoint}/'
        )
        response = self.__session.post(full_url, json=parameters, timeout=30)
        response.raise_for_status()
        return response.json()
