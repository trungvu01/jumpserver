"""Short-lived credential issuance binding for Windows auto rotation."""

from collections.abc import Mapping
from datetime import timezone as dt_timezone
from hmac import compare_digest

from django.core.cache import cache
from django.db import transaction

from accounts.models import Account
from common.utils import get_logger
from orgs.utils import tmp_to_org

logger = get_logger(__name__)

BINDING_TTL = 600


def _timestamp(value):
    if value is None:
        return None

    return value.astimezone(dt_timezone.utc).isoformat()


def _issued_key(token_id):
    return f"pam:rdp:issued:v1:{token_id}"


def _claimed_key(token_id):
    return f"pam:rdp:claimed:v1:{token_id}"


def _session_key(session_id):
    return f"pam:rdp:session:v1:{session_id}"


def _next_binding(previous, last_used, metadata, used_at, consumed):
    """Never replace evidence with a different credential revision."""

    if previous is None:
        if last_used is not None:
            return None

    else:
        if not isinstance(previous, dict):
            return None

        if previous.get("consumed"):
            return None

        if previous.get("used_at") != last_used:
            return None

        if previous.get("metadata") != metadata:
            return None

    return {
        "metadata": metadata,
        "used_at": used_at,
        "consumed": consumed is True,
    }


def record_credential_issue(
    token,
    account,
    data,
    service_user,
    used_at,
    consumed,
):
    """Record metadata for the exact credential returned to Koko."""

    if token.protocol != "rdp":
        return

    if service_user is None:
        return

    try:
        with transaction.atomic():
            _record_credential_issue(
                token,
                account,
                data,
                service_user,
                used_at,
                consumed,
            )

    except Exception:
        # Optional rotation evidence must not prevent RDP access.
        logger.warning("PAM RDP credential binding unavailable")


def _record_credential_issue(
    token,
    account,
    data,
    service_user,
    used_at,
    consumed,
):
    terminal = getattr(service_user, "terminal", None)

    if (
        not getattr(service_user, "is_service_account", False)
        or not terminal
        or terminal.type not in ("koko", "lion")
        or token.is_reusable
        or token.personal_credential_id
        or token.input_secret
        or not token.account
        or token.account.startswith("@")
        or not token.asset
        or token.asset.platform.type != "windows"
        or not isinstance(account, Account)
        or account._state.adding
    ):
        return

    if not isinstance(data, Mapping):
        return

    issued = data.get("account")

    if not isinstance(issued, Mapping):
        return

    with tmp_to_org(token.org_id):
        current = Account.objects.select_for_update().filter(
            pk=account.pk,
            asset_id=token.asset_id,
            org_id=token.org_id,
            is_active=True,
            secret_reset=True,
            secret_type="password",
        ).first()

        if not current:
            return

        if (
            current.follows_template
            or current.secret_has_save_to_vault
            or account.version != current.version
            or type(current.version) is not int
            or current.version < 0
            or str(issued.get("id")) != str(current.pk)
            or issued.get("username") != current.username
            or not current.username
            or chr(92) in current.username
            or "@" in current.username
        ):
            return

        # Compare the serialized password against the locked
        # database credential. Neither value is persisted here.
        issued_secret = issued.get("secret")
        stored_secret = current._secret

        if (
            not isinstance(issued_secret, str)
            or not isinstance(stored_secret, str)
            or not issued_secret
            or not compare_digest(
                issued_secret.encode("utf-8"),
                stored_secret.encode("utf-8"),
            )
        ):
            return

        metadata = {
            "token_id": str(token.pk),
            "terminal_id": str(terminal.pk),
            "account_id": str(current.pk),
            "asset_id": str(token.asset_id),
            "user_id": str(token.user_id),
            "org_id": str(token.org_id),
            "account_version": current.version,
        }

        key = _issued_key(token.pk)

        binding = _next_binding(
            cache.get(key),
            _timestamp(token.date_last_used),
            metadata,
            _timestamp(used_at),
            consumed,
        )

        if binding is None:
            return

        cache.set(key, binding, BINDING_TTL)

        logger.info(
            "PAM RDP credential evidence recorded: "
            "account=%s version=%s consumed=%s",
            current.pk,
            current.version,
            consumed,
        )


def bind_rdp_session(session, token_id):
    """Bind one consumed token to one PAM session."""

    if session.protocol != "rdp" or not token_id:
        return

    try:
        with transaction.atomic():
            _bind_rdp_session(session, token_id)

    except Exception:
        logger.warning(
            "PAM RDP session binding unavailable: session=%s",
            session.pk,
        )


def _bind_rdp_session(session, token_id):
    from authentication.models import ConnectionToken

    binding = cache.get(_issued_key(token_id))

    if not isinstance(binding, dict):
        return

    if binding.get("consumed") is not True:
        return

    metadata = binding.get("metadata")

    if not isinstance(metadata, dict):
        return

    expected = {
        "token_id": str(token_id),
        "terminal_id": str(session.terminal_id),
        "account_id": str(session.account_id),
        "asset_id": str(session.asset_id),
        "user_id": str(session.user_id),
        "org_id": str(session.org_id),
    }

    if any(
        metadata.get(key) != value
        for key, value in expected.items()
    ):
        return

    with tmp_to_org(session.org_id):
        token = ConnectionToken.objects.filter(
            pk=token_id,
        ).first()

        if (
            not token
            or token.protocol != "rdp"
            or token.is_reusable
            or not token.is_expired
            or _timestamp(token.date_last_used)
                != binding.get("used_at")
        ):
            return

        version = metadata.get("account_version")

        if type(version) is not int or version < 0:
            return

        if not Account.objects.filter(
            pk=session.account_id,
            asset_id=session.asset_id,
            org_id=session.org_id,
            version=version,
        ).exists():
            return

        # Atomic claim: one token cannot bind another session.
        if not cache.add(
            _claimed_key(token_id),
            str(session.pk),
            BINDING_TTL,
        ):
            return

        cache.set(
            _session_key(session.pk),
            {
                **metadata,
                "session_id": str(session.pk),
                "used_at": binding["used_at"],
            },
            BINDING_TTL,
        )

        logger.info(
            "PAM_RDP_CREDENTIAL_BOUND session=%s version=%s",
            session.pk,
            version,
        )


def get_rdp_session_binding(session):
    """Validate current issuance evidence without consuming it."""

    from authentication.models import ConnectionToken

    try:
        if (
            session.protocol != "rdp"
            or session.is_finished
            or not session.is_success
        ):
            return None

        binding = cache.get(_session_key(session.pk))

        if not isinstance(binding, dict):
            return None

        expected = {
            "session_id": str(session.pk),
            "terminal_id": str(session.terminal_id),
            "account_id": str(session.account_id),
            "asset_id": str(session.asset_id),
            "user_id": str(session.user_id),
            "org_id": str(session.org_id),
        }

        if any(
            binding.get(key) != value
            for key, value in expected.items()
        ):
            return None

        version = binding.get("account_version")
        token_id = binding.get("token_id")

        if type(version) is not int or version < 0:
            return None

        if not isinstance(token_id, str) or not token_id:
            return None

        if cache.get(_claimed_key(token_id)) != str(session.pk):
            return None

        issued = cache.get(_issued_key(token_id))

        if (
            not isinstance(issued, dict)
            or issued.get("consumed") is not True
            or issued.get("used_at") != binding.get("used_at")
        ):
            return None

        metadata = {
            key: value
            for key, value in binding.items()
            if key not in ("session_id", "used_at")
        }

        if issued.get("metadata") != metadata:
            return None

        with tmp_to_org(session.org_id):
            token = ConnectionToken.objects.filter(
                pk=token_id,
            ).first()

            if (
                not token
                or token.protocol != "rdp"
                or token.is_reusable
                or not token.is_expired
                or _timestamp(token.date_last_used)
                    != binding["used_at"]
            ):
                return None

            account = Account.objects.filter(
                pk=session.account_id,
                asset_id=session.asset_id,
                org_id=session.org_id,
                version=version,
                is_active=True,
                secret_reset=True,
                secret_type="password",
            ).first()

            if not account:
                return None

            if (
                account.follows_template
                or account.secret_has_save_to_vault
                or not account.has_secret
                or not account.asset.is_active
                or account.asset.platform.type != "windows"
            ):
                return None

        return dict(binding)

    except Exception:
        logger.warning(
            "PAM RDP binding validation unavailable: session=%s",
            session.pk,
        )
        return None
