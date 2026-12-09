import os
import time
from pathlib import Path

import yaml

from django.conf import settings
from django.utils.translation import gettext_lazy as _

from accounts.const import (
    AutomationTypes, SecretStrategy, ChangeSecretRecordStatusChoice
)
from accounts.models import ChangeSecretRecord
from accounts.notifications import ChangeSecretExecutionTaskMsg
from accounts.serializers import ChangeSecretRecordBackUpSerializer
from common.const import Status
from common.utils import get_logger
from common.utils.file import encrypt_and_compress_zip_file
from common.utils.timezone import local_now_filename
from ops.ansible.utils import escape_jinja2_syntax
from ..base.manager import BaseChangeSecretPushManager

logger = get_logger(__name__)


class ChangeSecretManager(BaseChangeSecretPushManager):
    ansible_account_prefer = ''

    @classmethod
    def method_type(cls):
        return AutomationTypes.change_secret

    def get_inconclusive_probe(self, result):
        probe = super().get_inconclusive_probe(result)

        snapshot = self.execution.snapshot or {}
        context = snapshot.get('pam_auto_rotation') or {}

        # Keep existing behavior for Linux and normal automation.
        if context.get('protocol') != 'rdp':
            return probe

        # An explicitly inconclusive result must never synchronize
        # the candidate password during Windows automatic rotation.
        if probe is not None:
            return {
                **probe,
                'sync_candidate': False,
            }

        result = result or {}
        tasks = result.get('ok')

        if tasks is None:
            tasks = result

        for task in tasks.values():
            if not isinstance(task, dict):
                continue

            data = task.get('res') or {}
            facts = data.get('ansible_facts') or {}
            marker = facts.get('jms_credential_probe') or {}

            if (
                marker.get('auth_status') == 'verified'
                and marker.get('reason_code')
                    == 'WINDOWS_LOCAL_VERIFY_SUCCESS'
                and marker.get('change_succeeded') is True
                and marker.get('sync_candidate') is True
            ):
                return None

        # Host success alone does not prove that the new
        # Windows password was independently verified.
        return {
            'auth_status': 'unknown',
            'reason_code': 'WINDOWS_VERIFY_MARKER_MISSING',
            'sync_candidate': False,
        }

    def windows_auto_rotation_requested(self):
        snapshot = self.execution.snapshot or {}

        return bool(
            self.is_pam_auto_rotation
            or snapshot.get('pam_auto_rotation')
        )

    def check_windows_auto_rotation(self, platform):
        snapshot = self.execution.snapshot or {}
        context = snapshot.get('pam_auto_rotation') or {}

        if (
            os.getenv(
                'PAM_WINDOWS_AUTO_ROTATION_ENABLED', 'false'
            ).lower() != 'true'
            or not self.is_pam_auto_rotation
            or context.get('protocol') != 'rdp'
            or context.get('mode') != 'scheduled'
            or context.get('execution_id') != str(self.execution.pk)
            or snapshot.get('record_map')
            or platform.type != 'windows'
            or platform.automation.change_secret_method
                != 'change_secret_local_windows'
        ):
            raise ValueError(
                'Windows automatic rotation is not approved'
            )

    def get_runners_by_platform(self, platform, _assets, _index):
        if (
            platform.type == 'windows'
            and self.windows_auto_rotation_requested()
        ):
            self.check_windows_auto_rotation(platform)

        return super().get_runners_by_platform(
            platform, _assets, _index
        )

    def generate_playbook(self, method, sub_playbook_dir):
        playbook_path = super().generate_playbook(
            method, sub_playbook_dir
        )

        if not playbook_path:
            return None

        windows_dir = (
            Path(__file__).resolve().parent
            / 'host' / 'windows'
        )

        is_windows = (
            Path(method['dir']).resolve()
            == windows_dir.resolve()
        )

        if not (
            is_windows
            and self.windows_auto_rotation_requested()
        ):
            return playbook_path

        destination = Path(playbook_path)
        source = destination.parent / 'pam_auto_rotation.yml'

        if not source.is_file():
            raise ValueError(
                'Windows automatic rotation playbook missing'
            )

        plays = yaml.safe_load(source.read_text())

        if not isinstance(plays, list) or not plays:
            raise ValueError(
                'Invalid Windows automatic rotation playbook'
            )

        for play in plays:
            play['hosts'] = 'all'

        destination.write_text(
            yaml.safe_dump(plays, sort_keys=False)
        )

        return playbook_path

    @staticmethod
    def configure_windows_rotation_psrp(asset, h):
        # Only direct Windows WinRM connections are supported
        # by automatic rotation in this version.
        asset_info = h.get('jms_asset') or {}

        if (
            asset_info.get('protocol') != 'winrm'
            or h.get('ansible_connection') != 'winrm'
        ):
            raise ValueError(
                'Windows automatic rotation requires WinRM'
            )

        if (
            h.get('jms_gateway')
            or h.get('ansible_ssh_common_args')
            or asset_info.get('ansible_ssh_common_args')
        ):
            raise ValueError(
                'Windows automatic rotation via gateway '
                'is not supported'
            )

        if h.get('ansible_host') != asset.address:
            raise ValueError(
                'Windows automatic rotation requires '
                'a direct asset connection'
            )

        try:
            port = int(h.get('ansible_port'))
        except (TypeError, ValueError):
            raise ValueError(
                'Invalid Windows WinRM port'
            )

        if not 1 <= port <= 65535:
            raise ValueError(
                'Invalid Windows WinRM port'
            )

        scheme = h.get('ansible_winrm_scheme')

        if scheme not in ('http', 'https'):
            raise ValueError(
                'Invalid Windows WinRM transport'
            )

        # Do not inherit untested PSRP-specific overrides.
        if any(
            key.startswith('ansible_psrp_')
            for key in h
        ):
            raise ValueError(
                'Custom PSRP overrides are not supported '
                'for automatic rotation'
            )

        h.update({
            'ansible_connection': 'psrp',
            'ansible_shell_type': 'powershell',
            'ansible_port': port,
            'ansible_psrp_protocol': scheme,
            'ansible_psrp_auth': 'ntlm',
            'ansible_psrp_message_encryption': 'always',
            'ansible_psrp_reconnection_retries': 0,
            'ansible_psrp_cert_validation': 'validate',
        })

        # Remove settings specific to the WinRM plugin.
        for key in list(h):
            if key.startswith('ansible_winrm_'):
                h.pop(key)

        return h

    def gen_account_inventory(self, account, asset, h, path_dir):
        windows_rotation = (
            asset.platform.type == 'windows'
            and self.windows_auto_rotation_requested()
        )

        if windows_rotation:
            self.check_windows_auto_rotation(asset.platform)

            if (
                account.secret_type != 'password'
                or not account.has_secret
                or not account.is_active
                or not account.secret_reset
            ):
                raise ValueError(
                    'Windows account is not eligible for rotation'
                )

            from accounts.scheduled_rotation import (
                eligible_scheduled_account,
            )

            rotation_context = (
                (self.execution.snapshot or {}).get(
                    'pam_auto_rotation'
                ) or {}
            )

            eligible = eligible_scheduled_account(
                account.pk,
                asset.pk,
                account.org_id,
                rotation_context,
            )

            if (
                not eligible
                or rotation_context.get('execution_id')
                    != str(self.execution.pk)
            ):
                raise ValueError(
                    'Windows scheduled rotation authorization failed'
                )

            username = eligible.username

            h = self.configure_windows_rotation_psrp(asset, h)

        record = self.get_or_create_record(asset, account, h['name'])
        new_secret, private_key_path = self.handle_ssh_secret(account.secret_type, record.new_secret, path_dir)
        h = self.gen_inventory(h, account, new_secret, private_key_path, asset, path_dir)
        if (
                asset.platform.type == 'oracle'
                and h['jms_asset'].get(
                    'oracle_change_secret_with_old_password', False
                )
        ):
            if not record.old_secret:
                raise ValueError(_(
                    'The currently managed password is required when Oracle '
                    'password changes use the REPLACE clause'
                ))
            h['account']['old_secret'] = escape_jinja2_syntax(
                record.old_secret
            )
        origin = record.execution.snapshot if record.execution else {}

        if (origin or {}).get('pam_auto_rotation'):
            h['pam_auto_rotation'] = True

        if windows_rotation:
            if not record.old_secret:
                raise ValueError(
                    'Current Windows password is required'
                )

            h['account']['old_secret'] = escape_jinja2_syntax(
                record.old_secret
            )

            h['pam_windows_rotation_mode'] = 'scheduled'
            h['pam_windows_target_username'] = username

            h['pam_windows_rotation_approved'] = True

        return h, record

    def get_or_create_record(self, asset, account, name):
        asset_account_id = f'{asset.id}-{account.id}'

        if asset_account_id in self.record_map:
            record_id = self.record_map[asset_account_id]
            record = ChangeSecretRecord.objects.filter(id=record_id).first()
            if not record:
                raise ValueError(_(
                    'Change secret record not found: %(record_id)s'
                ) % {'record_id': record_id})
            origin = record.execution.snapshot if record.execution else {}

            if (origin or {}).get('pam_auto_rotation'):
                account.refresh_from_db()

                if (
                    record.status not in ('unverified', 'failed')
                    or not record.date_finished
                    or not record.execution.date_finished
                    or record.account_id != account.id
                    or record.asset_id != asset.id
                    or account.asset_id != asset.id
                    or account.version != record.account_version
                    or account.secret != record.old_secret
                    or not account.is_active
                    or not account.secret_reset
                    or account.secret_type != 'password'
                    or account.asset.platform.type != 'linux'
                ):
                    raise ValueError(
                        "Automatic rotation retry safety check failed"
                    )

            record.status = ChangeSecretRecordStatusChoice.pending.value
            record.error = ''
            record.date_finished = None
            record.save(update_fields=['status', 'error', 'date_finished'])
        else:
            new_secret = self.get_secret(account)
            record = self.create_record(asset, account, new_secret)

        self.name_record_mapper[name] = record
        return record

    def create_record(self, asset, account, new_secret):
        # Persist both the old and candidate secret before touching the remote
        # account. If the worker is killed after the remote change, the
        # candidate remains recoverable and the record stays pending.
        record = ChangeSecretRecord.objects.create(
            asset=asset, account=account, execution=self.execution,
            old_secret=account.secret, new_secret=new_secret,
            account_version=account.version,
            comment=f'{account.username}@{asset.address}'
        )
        return record

    def check_secret(self):
        if self.secret_strategy == SecretStrategy.custom \
                and not self.execution.snapshot.get('secret'):
            print(_("Secret cannot be empty"))
            return False
        return True

    def get_runners(self):
        if not self.check_secret():
            self.status = Status.failed
            return []
        return super().get_runners()

    @staticmethod
    def get_summary(records):
        succeed, failed, unverified = (
            BaseChangeSecretPushManager.get_record_result_counts(records)
        )
        total = succeed + failed + unverified
        summary = _(
            'Successful: %(success)s, Needs verification: %(unverified)s, '
            'Failed: %(failed)s, Total: %(total)s'
        ) % {
            'success': succeed,
            'unverified': unverified,
            'failed': failed,
            'total': total,
        }
        return summary

    def print_summary(self):
        records = list(self.name_record_mapper.values())
        success, failed, unverified = self.get_record_result_counts(records)
        self.print_result_summary(
            success,
            failed,
            unverified,
            total=success + failed + unverified,
            include_unverified=True,
        )

    def send_report_if_need(self, *args, **kwargs):
        if self.secret_type and not self.check_secret():
            return

        records = list(self.name_record_mapper.values())
        if self.record_map:
            return

        recipients = self.execution.recipients
        if not recipients:
            return

        if not records:
            return

        summary = self.get_summary(records)
        self.send_record_mail(recipients, records, summary)

    def send_record_mail(self, recipients, records, summary):
        name = self.execution.snapshot['name']
        path = os.path.join(os.path.dirname(settings.BASE_DIR), 'tmp')
        filename = os.path.join(path, f'{name}-{local_now_filename()}-{time.time()}.xlsx')
        if not self.create_file(records, filename):
            return

        for user in recipients:
            attachments = []
            if user.secret_key:
                attachment = os.path.join(path, f'{name}-{local_now_filename()}-{time.time()}.zip')
                encrypt_and_compress_zip_file(attachment, user.secret_key, [filename])
                attachments = [attachment]
            ChangeSecretExecutionTaskMsg(name, user, summary).publish(attachments)
        os.remove(filename)

    @staticmethod
    def create_file(records, filename):
        from itertools import islice
        from xlsxwriter import Workbook

        serializer_cls = ChangeSecretRecordBackUpSerializer
        records = iter(records)
        batch = list(islice(records, 500))
        if not batch:
            return False

        with Workbook(filename, {'constant_memory': True}) as wb:
            ws = wb.add_worksheet('Sheet1')
            serializer = serializer_cls(batch, many=True)
            header = [str(v.label) for v in serializer.child.fields.values()]
            for col_index, value in enumerate(header):
                ws.write_string(0, col_index, value)
            row_index = 1
            while batch:
                serializer = serializer_cls(batch, many=True)
                for row in serializer.data:
                    for col_index, value in enumerate(row.values()):
                        ws.write_string(row_index, col_index, str(value))
                    row_index += 1
                batch = list(islice(records, 500))
        return True

    def get_report_template(self):
        return "accounts/change_secret_report.html"
