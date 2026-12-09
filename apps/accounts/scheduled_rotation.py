import os
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from accounts.const import AutomationTypes, SecretStrategy
from accounts.models import (
    Account,
    AccountAutoRotationSchedule,
    AutomationExecution,
    ChangeSecretRecord,
)
from accounts.rotation_schedule import validate_rotation_account
from common.const import Status
from orgs.utils import tmp_to_org


def scheduler_enabled():
    return all(
        os.getenv(key, "false").lower() == "true"
        for key in (
            "PAM_AUTO_ROTATION_ENABLED",
            "PAM_SCHEDULED_ROTATION_ENABLED",
        )
    )


def account_change_lock_busy(account_id):
    """
    Inspect JumpServer's existing credential-change lock.

    This is an advisory check. The automation manager
    still acquires the authoritative account lock.
    """
    lock = cache.lock(
        f"account-change-secret:{account_id}",
        id=str(uuid.uuid4()),
        auto_renewal=False,
    )
    return bool(lock.get_owner_id())


def scheduled_execution_account_id(execution):
    if execution.type != AutomationTypes.change_secret:
        return None

    snapshot = execution.snapshot or {}
    context = snapshot.get("pam_auto_rotation") or {}
    accounts = snapshot.get("accounts") or []

    if (
        not isinstance(context, dict)
        or context.get("mode") != "scheduled"
        or context.get("execution_id") != str(execution.pk)
        or not isinstance(accounts, list)
        or len(accounts) != 1
    ):
        return None

    return accounts[0]


def scheduled_queue_managed(execution):
    if (
        execution.status != Status.pending
        or execution.date_start is not None
    ):
        return False

    account_id = scheduled_execution_account_id(execution)

    if not account_id:
        return False

    with tmp_to_org(execution.org_id):
        return AccountAutoRotationSchedule.objects.filter(
            account_id=account_id,
            execution_id=execution.pk,
            status__in=("queued", "running"),
        ).exists()


def account_allowed(account):
    try:
        validate_rotation_account(account)
    except ValidationError:
        return False

    if (
        settings.XPACK_LICENSE_IS_VALID
        and settings.CHANGE_SECRET_AFTER_SESSION_END
    ):
        return False

    # Respect the existing secure-mode configuration.
    if settings.CHANGE_AUTH_PLAN_SECURE_MODE_ENABLED:
        if (
            account.privileged
            or account.username.lower() in ("root", "administrator")
        ):
            return False

    latest = ChangeSecretRecord.objects.filter(
        account_id=account.pk,
    ).order_by("-date_created", "-id").first()

    if latest and (
        latest.status != "success"
        or not latest.date_finished
    ):
        return False

    return True


def rotation_protocol(account):
    platform_type = account.asset.platform.type

    return {
        "linux": "ssh",
        "windows": "rdp",
    }.get(platform_type)


def eligible_scheduled_account(
    account_id, asset_id, org_id, context
):
    if not scheduler_enabled():
        return None

    if context.get("mode") != "scheduled":
        return None

    account = Account.objects.filter(
        pk=account_id,
        asset_id=asset_id,
        org_id=org_id,
    ).first()

    if not account or not account_allowed(account):
        return None

    if context.get("protocol") != rotation_protocol(account):
        return None

    version = context.get("account_version")

    if type(version) is not int or account.version != version:
        return None

    schedule = AccountAutoRotationSchedule.objects.filter(
        account_id=account.pk,
        enabled=True,
        status="running",
    ).first()

    if not schedule:
        return None

    if str(schedule.execution_id) != context.get("execution_id"):
        return None

    return account


def pause_schedule(schedule, status):
    schedule.status = status
    schedule.enabled = False
    schedule.next_at = None
    schedule.dispatch_at = None
    schedule.save(update_fields=[
        "status", "enabled", "next_at", "dispatch_at",
    ])


def defer_queued_execution(schedule, execution):
    """
    Caller holds account, schedule and execution row locks.

    A queued execution may be replaced only when it has
    not started and has no credential change record.
    """

    if (
        schedule.status != "queued"
        or str(schedule.execution_id) != str(execution.pk)
        or execution.status != Status.pending
        or execution.date_start is not None
        or execution.date_finished is not None
    ):
        return False

    if ChangeSecretRecord.objects.filter(
        execution_id=execution.pk,
    ).exists():
        pause_schedule(schedule, "needs_review")
        return False

    execution.status = Status.canceled
    execution.date_finished = timezone.now()

    execution.save(update_fields=[
        "status", "date_finished",
    ])

    schedule.status = "idle"
    schedule.execution_id = None
    schedule.dispatch_at = None

    if not schedule.enabled:
        schedule.next_at = None

    schedule.save(update_fields=[
        "status", "execution_id",
        "dispatch_at", "next_at",
    ])

    return True


def defer_dispatched_execution(account_id, org_id, execution_id):
    """
    Handle an unsuccessful or uncertain broker publish.

    An already claimed execution is never deferred.
    """

    with tmp_to_org(org_id), transaction.atomic():
        account = Account.objects.select_for_update().filter(
            pk=account_id,
            org_id=org_id,
        ).first()

        if not account:
            return False

        schedule = (
            AccountAutoRotationSchedule.objects
            .select_for_update()
            .filter(account_id=account.pk)
            .first()
        )

        if (
            not schedule
            or schedule.status != "queued"
            or str(schedule.execution_id) != str(execution_id)
        ):
            return False

        execution = (
            AutomationExecution.objects
            .select_for_update()
            .filter(
                pk=execution_id,
                type=AutomationTypes.change_secret,
            )
            .first()
        )

        if not execution:
            pause_schedule(schedule, "needs_review")
            return False

        return defer_queued_execution(schedule, execution)


def complete_schedule(schedule, execution, account):
    """Called while the account and schedule are locked."""

    if not execution.is_finished:
        return False

    records = list(ChangeSecretRecord.objects.filter(
        execution_id=execution.pk,
        account_id=account.pk,
        asset_id=account.asset_id,
    )[:2])

    context = (execution.snapshot or {}).get(
        "pam_auto_rotation", {}
    )

    version = context.get("account_version")

    if (
        execution.is_success
        and len(records) == 1
        and records[0].status == "success"
        and records[0].date_finished
        and type(version) is int
        and records[0].account_version == version
        and account.version == version + 1
        and bool(records[0].new_secret)
        and records[0].old_secret != records[0].new_secret
        and account.secret == records[0].new_secret
    ):
        schedule.status = "idle"
        schedule.last_at = records[0].date_finished

        schedule.next_at = (
            schedule.last_at
            + timedelta(minutes=schedule.interval_minutes)
            if schedule.enabled else None
        )

        schedule.execution_id = None
        schedule.dispatch_at = None

        schedule.save(update_fields=[
            "status", "last_at", "next_at",
            "execution_id", "dispatch_at",
        ])

    elif (
        records
        or execution.is_success
        or (
            execution.date_start is not None
            and (execution.result or {}).get("interruption")
        )
    ):
        # Never retry an interrupted, already claimed rotation
        # until the remote credential state is verified.
        pause_schedule(schedule, "needs_review")

    else:
        # No change record means no remote password operation
        # should have started through this engine.
        pause_schedule(schedule, "failed")

    return True


def create_execution(account, schedule):
    from assets.tasks.common import generate_automation_execution_data

    execution_id = str(uuid.uuid4())
    name = "PAM Scheduled Password Rotation"

    context = {
        "mode": "scheduled",
        "protocol": rotation_protocol(account),
        "execution_id": execution_id,
        "account_version": account.version,
    }

    snapshot = {
        "accounts": [str(account.pk)],
        "assets": [str(account.asset_id)],
        "secret_type": "password",
        "secret_strategy": str(SecretStrategy.random),
        "check_conn_after_change": True,
        "pam_auto_rotation": context,
    }

    data = generate_automation_execution_data(
        name,
        AutomationTypes.change_secret,
        snapshot,
    )

    data["id"] = execution_id

    data["snapshot"]["celery_task_id"] = execution_id
    data["snapshot"].pop("celery_worker_hostname", None)

    execution = AutomationExecution.objects.create(
        type=AutomationTypes.change_secret,
        **data,
    )

    schedule.execution_id = execution.pk
    schedule.status = "queued"
    schedule.dispatch_at = None

    schedule.save(update_fields=[
        "execution_id", "status", "dispatch_at",
    ])

    return execution


def prepare_schedule(account_id, org_id):
    """
    Serialize schedule operations against the account row.
    Return an execution ID only when dispatch is required.
    """

    now = timezone.now()

    with tmp_to_org(org_id), transaction.atomic():
        account = Account.objects.select_for_update().filter(
            pk=account_id,
            org_id=org_id,
        ).first()

        if not account:
            return None

        schedule = (
            AccountAutoRotationSchedule.objects
            .select_for_update()
            .filter(account_id=account.pk)
            .first()
        )

        if not schedule:
            return None

        if schedule.status in ("queued", "running"):
            execution = AutomationExecution.objects.select_for_update().filter(
                pk=schedule.execution_id,
                type=AutomationTypes.change_secret,
            ).first()

            if not execution:
                pause_schedule(schedule, "needs_review")
                return None

            if complete_schedule(schedule, execution, account):
                return None

            if schedule.status == "running":
                return None

            if execution.status != Status.pending:
                return None

            if not schedule.enabled:
                if not defer_queued_execution(schedule, execution):
                    pause_schedule(schedule, "needs_review")
                return None

        elif schedule.status == "idle":
            if not (
                schedule.enabled
                and (
                    schedule.next_at is None
                    or schedule.next_at <= now
                )
                and scheduler_enabled()
            ):
                return None

            if account_change_lock_busy(account.pk):
                return None

            if not account_allowed(account):
                pause_schedule(schedule, "failed")
                return None

            execution = create_execution(account, schedule)

        else:
            return None

        if not scheduler_enabled():
            return None

        # Dispatch each execution once. Never reuse a Celery task ID.
        # Interrupted executions are handled by the recovery watchdog.
        if schedule.dispatch_at is not None:
            if (
                schedule.status == "queued"
                and execution.status == Status.pending
                and schedule.dispatch_at
                    <= now - timedelta(minutes=10)
            ):
                defer_queued_execution(schedule, execution)

            return None

        schedule.dispatch_at = now
        schedule.save(update_fields=["dispatch_at"])

        return str(execution.pk)


def reconcile_schedule(
    account_id, org_id, expected_execution_id=None
):
    with tmp_to_org(org_id), transaction.atomic():
        account = Account.objects.select_for_update().filter(
            pk=account_id,
            org_id=org_id,
        ).first()

        if not account:
            return

        schedule = (
            AccountAutoRotationSchedule.objects
            .select_for_update()
            .filter(account_id=account.pk)
            .first()
        )

        if not schedule or not schedule.execution_id:
            return

        if (
            expected_execution_id is not None
            and str(schedule.execution_id)
                != str(expected_execution_id)
        ):
            return

        if schedule.status not in ("queued", "running"):
            return

        execution = AutomationExecution.objects.select_for_update().filter(
            pk=schedule.execution_id,
            type=AutomationTypes.change_secret,
        ).first()

        if not execution:
            pause_schedule(schedule, "needs_review")
            return

        complete_schedule(schedule, execution, account)
