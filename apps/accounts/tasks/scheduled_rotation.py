import uuid

from celery import shared_task
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from accounts.const import AutomationTypes
from common.const import Status
from common.utils import get_logger
from ops.celery.decorator import register_as_period_task
from orgs.utils import tmp_to_org, tmp_to_root_org

logger = get_logger(__name__)

__all__ = [
    "scan_scheduled_password_rotations",
    "execute_scheduled_password_rotation",
]


@shared_task(
    verbose_name=_("Scan scheduled password rotations"),
)
@register_as_period_task(interval=60)
def scan_scheduled_password_rotations():
    from accounts.models import AccountAutoRotationSchedule
    from accounts.scheduled_rotation import (
        defer_dispatched_execution,
        prepare_schedule,
        scheduler_enabled,
    )

    if not scheduler_enabled():
        return

    with tmp_to_root_org():
        targets = list(
            AccountAutoRotationSchedule.objects.filter(
                (
                    Q(enabled=True, status="idle")
                    & (
                        Q(next_at__isnull=True)
                        | Q(next_at__lte=timezone.now())
                    )
                )
                | Q(status__in=("queued", "running"))
            ).values_list(
                "account_id",
                "account__org_id",
            )
        )

    for account_id, org_id in targets:
        try:
            execution_id = prepare_schedule(
                account_id, org_id
            )

            if execution_id:
                try:
                    execute_scheduled_password_rotation.apply_async(
                        args=[
                            execution_id,
                            str(account_id),
                            str(org_id),
                        ],
                        task_id=execution_id,
                    )

                except Exception:
                    deferred = defer_dispatched_execution(
                        account_id,
                        org_id,
                        execution_id,
                    )

                    logger.warning(
                        "Scheduled rotation publish failed: "
                        "execution=%s deferred=%s",
                        execution_id,
                        deferred,
                    )

        except Exception:
            logger.error(
                "Scheduled rotation scan failed: account=%s",
                account_id,
            )


@shared_task(
    bind=True,
    queue="ansible",
    verbose_name=_("Execute scheduled password rotation"),
)
def execute_scheduled_password_rotation(
    self, execution_id, account_id, org_id
):
    from accounts.models import (
        Account,
        AccountAutoRotationSchedule,
        AutomationExecution,
    )
    from accounts.scheduled_rotation import (
        account_allowed,
        account_change_lock_busy,
        defer_queued_execution,
        reconcile_schedule,
        rotation_protocol,
        scheduler_enabled,
    )

    if not scheduler_enabled():
        return

    with tmp_to_org(org_id):
        initial = Account.objects.filter(
            pk=account_id,
            org_id=org_id,
        ).first()

        if not initial:
            return

        timeout = int(
            getattr(
                settings,
                "ANSIBLE_AUTOMATION_TOTAL_TIMEOUT",
                21600,
            ) or 0
        )

        asset_lock = cache.lock(
            f"pam-auto-rotation-asset:{initial.asset_id}",
            expire=max(timeout + 600, 3600)
                if timeout else 86400,
            id=str(uuid.uuid4()),
            auto_renewal=False,
        )

        asset_lock_acquired = False

        claimed = False

        try:
            with transaction.atomic():
                account = Account.objects.select_for_update().filter(
                    pk=account_id,
                    org_id=org_id,
                    asset_id=initial.asset_id,
                ).first()

                schedule = (
                    AccountAutoRotationSchedule.objects
                    .select_for_update()
                    .filter(account_id=account_id)
                    .first()
                )

                if not account or not schedule:
                    return

                if (
                    not schedule.enabled
                    or schedule.status != "queued"
                    or str(schedule.execution_id) != execution_id
                ):
                    return

                execution = (
                    AutomationExecution.objects
                    .select_for_update()
                    .filter(
                        pk=execution_id,
                        type=AutomationTypes.change_secret,
                        status=Status.pending,
                        date_finished__isnull=True,
                    )
                    .first()
                )

                if not execution:
                    return

                snapshot = execution.snapshot or {}
                context = snapshot.get("pam_auto_rotation") or {}

                if (
                    not scheduler_enabled()
                    or execution.date_start is not None
                    or snapshot.get("accounts") != [str(account.pk)]
                    or snapshot.get("assets") != [str(account.asset_id)]
                    or context.get("mode") != "scheduled"
                    or context.get("protocol") != rotation_protocol(account)
                    or context.get("execution_id") != execution_id
                    or context.get("account_version") != account.version
                ):
                    execution.status = Status.failed
                    execution.date_finished = timezone.now()
                    execution.save(update_fields=[
                        "status", "date_finished",
                    ])
                    return

                if account_change_lock_busy(account.pk):
                    deferred = defer_queued_execution(
                        schedule, execution
                    )

                    logger.info(
                        "Scheduled rotation deferred by account lock: "
                        "account=%s execution=%s deferred=%s",
                        account.pk, execution_id, deferred,
                    )
                    return

                if not account_allowed(account):
                    execution.status = Status.failed
                    execution.date_finished = timezone.now()
                    execution.save(update_fields=[
                        "status", "date_finished",
                    ])
                    return

                asset_lock_acquired = asset_lock.acquire(
                    blocking=False
                )

                if not asset_lock_acquired:
                    deferred = defer_queued_execution(
                        schedule, execution
                    )

                    logger.info(
                        "Scheduled rotation deferred: "
                        "asset=%s execution=%s deferred=%s",
                        initial.asset_id,
                        execution_id,
                        deferred,
                    )
                    return

                execution.status = Status.running
                execution.date_start = timezone.now()

                snapshot["celery_task_id"] = str(self.request.id)
                snapshot["celery_worker_hostname"] = (
                    self.request.hostname
                )

                execution.snapshot = snapshot

                execution.save(update_fields=[
                    "status", "date_start", "snapshot",
                ])

                schedule.status = "running"
                schedule.save(update_fields=["status"])

            claimed = True

            # Execute outside the database transaction.
            execution.start()

        except Exception:
            logger.error(
                "Scheduled rotation execution failed: execution=%s",
                execution_id,
            )

        finally:
            retain_asset_lock = claimed

            try:
                if claimed:
                    execution.refresh_from_db()

                    if not execution.is_finished:
                        from accounts.automations.recovery import (
                            finalize_interrupted_execution,
                        )

                        finalize_interrupted_execution(
                            execution_id,
                            "Scheduled rotation interrupted.",
                        )

                    elif not (execution.result or {}).get("interruption"):
                        retain_asset_lock = False

                reconcile_schedule(
                    account_id,
                    org_id,
                    expected_execution_id=execution_id,
                )

            finally:
                if asset_lock_acquired and not retain_asset_lock:
                    try:
                        asset_lock.release()
                    except Exception:
                        logger.error(
                            "Scheduled rotation asset lock release failed: "
                            "execution=%s",
                            execution_id,
                        )
