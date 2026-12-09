import os
import json
import re
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from accounts.const import SecretType, SecretStrategy
from accounts.models import Account, ChangeSecretRecord
from common.utils import get_logger
from orgs.utils import tmp_to_org

logger = get_logger(__name__)

COOLDOWN_SECONDS = 1800
PROTOCOL_PLATFORMS = {
    "ssh": "linux",
    "sftp": "linux",
    "rdp": "windows",
}

SUPPORTED_PROTOCOLS = set(PROTOCOL_PLATFORMS)


def is_auto_rotation_snapshot(snapshot):
    snapshot = snapshot or {}

    accounts = snapshot.get("accounts") or []
    assets = snapshot.get("assets") or []

    if len(accounts) != 1 or len(assets) != 1:
        return False

    context = snapshot.get("pam_auto_rotation")

    if (
        isinstance(context, dict)
        and context.get("mode") == "scheduled"
    ):
        return (
            context.get("protocol") in ("ssh", "rdp")
            and bool(context.get("execution_id"))
            and type(context.get("account_version")) is int
            and context["account_version"] >= 0
        )


    if context:
        return (
            isinstance(context, dict)
            and context.get("protocol") in SUPPORTED_PROTOCOLS
            and bool(context.get("session_id"))
        )

    record_map = snapshot.get("record_map") or {}
    key = f"{assets[0]}-{accounts[0]}"

    if len(record_map) != 1 or key not in record_map:
        return False

    record = ChangeSecretRecord.objects.filter(
        id=record_map[key],
        account_id=accounts[0],
        asset_id=assets[0],
    ).select_related("execution").first()

    if not record or not record.execution:
        return False

    origin = record.execution.snapshot or {}

    return bool(origin.get("pam_auto_rotation"))



def validate_rdp_identity(session, reason):
    """Validate reported RDP identity against the PAM account.

    Audit only: this does not authorize password rotation.
    """
    if session.protocol != "rdp":
        return None

    if not session.account_id:
        return None

    if not isinstance(reason, str) or len(reason) > 512:
        return None

    try:
        identity = json.loads(reason)
    except (ValueError, RecursionError):
        return None

    if not isinstance(identity, dict):
        return None

    if set(identity) != {
        "windows_session_id", "username", "domain"
    }:
        return None

    sid = identity["windows_session_id"]
    username = identity["username"]
    domain = identity["domain"]

    if type(sid) is not int or not 0 < sid <= 4294967295:
        return None

    if not isinstance(username, str):
        return None

    if not isinstance(domain, str):
        return None

    if not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", username):
        return None

    if username != username.strip():
        return None

    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", domain):
        return None

    with tmp_to_org(session.org_id):
        account = Account.objects.filter(
            id=session.account_id,
            asset_id=session.asset_id,
            org_id=session.org_id,
        ).first()

        if not account:
            return None

        expected = account.username or ""

        if not expected.isascii():
            return None

        if expected.lower() != username.lower():
            return None

    return identity



def validate_rdp_rotation_context(account, context):
    """Fail closed when Windows rotation evidence is incomplete."""

    if context.get("protocol") != "rdp":
        return False

    if context.get("rdp_logon_confirmed") is not True:
        return False

    identity = context.get("rdp_identity")
    version = context.get("account_version")

    if not isinstance(identity, dict):
        return False

    if set(identity) != {
        "windows_session_id", "username", "domain"
    }:
        return False

    if type(version) is not int or version < 0:
        return False

    if version != account.version:
        return False

    # Dynamic credentials require separate version binding.
    if account.follows_template:
        return False

    # Initially support locally stored managed credentials.
    if account.secret_has_save_to_vault:
        return False

    username = identity["username"]
    domain = identity["domain"]
    sid = identity["windows_session_id"]

    if not isinstance(username, str):
        return False

    if not isinstance(domain, str):
        return False

    if not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", username):
        return False

    if username != username.strip():
        return False

    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", domain):
        return False

    if type(sid) is not int or not 0 < sid <= 4294967295:
        return False

    expected = account.username or ""

    if not expected.isascii():
        return False

    return username.lower() == expected.lower()


def eligible_account(account_id, asset_id, org_id, context):
    # Connection-based automatic rotation is retired.
    if not isinstance(context, dict):
        return None

    if context.get("mode") != "scheduled":
        return None

    from accounts.scheduled_rotation import eligible_scheduled_account

    return eligible_scheduled_account(
        account_id,
        asset_id,
        org_id,
        context,
    )


def dispatch_rotation(account_id, context):
    from accounts.tasks import change_secret_accounts_to_assets_task

    try:
        change_secret_accounts_to_assets_task.apply_async(
            args=[[str(account_id)]],
            kwargs={
                "snapshot": {
                    "secret_strategy": str(SecretStrategy.random),
                    "check_conn_after_change": True,
                    "pam_auto_rotation": context,
                }
            },
            expires=300,
        )

        logger.info(
            "PAM auto rotation queued: account=%s session=%s",
            account_id,
            context["session_id"],
        )

    except Exception:
        logger.exception(
            "PAM auto rotation dispatch failed: account=%s",
            account_id,
        )


def on_connection_success(
    session,
    service_user,
    *,
    rdp_logon_confirmed=False,
):
    try:
        terminal = getattr(service_user, "terminal", None)

        if not terminal or terminal.pk != session.terminal_id:
            return

        if not session.is_success or session.is_finished:
            return

        if session.protocol not in SUPPORTED_PROTOCOLS:
            return

        # Guacamole tunnel readiness is not RDP logon.
        if (
            session.protocol == "rdp"
            and rdp_logon_confirmed is not True
        ):
            return

        if not session.account_id:
            return

        context = {
            "session_id": str(session.id),
            "protocol": session.protocol,
        }

        if session.protocol == "rdp":
            context["rdp_logon_confirmed"] = True

        with tmp_to_org(session.org_id):
            account = eligible_account(
                session.account_id,
                session.asset_id,
                session.org_id,
                context,
            )

            if not account:
                return

            context["account_version"] = account.version

            transaction.on_commit(
                lambda: dispatch_rotation(account.id, context)
            )

    except Exception:
        # Rotation must not interrupt the session lifecycle API.
        logger.exception(
            "PAM auto rotation trigger failed: session=%s",
            session.id,
        )
