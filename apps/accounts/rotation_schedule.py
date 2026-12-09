import os
import re
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework import serializers

from accounts.models import (
    AccountAutoRotationSchedule,
    ApplicationCredential,
)


class AccountRotationSettingsSerializer(serializers.Serializer):

    enabled = serializers.BooleanField(required=False)

    interval_minutes = serializers.ChoiceField(
        choices=AccountAutoRotationSchedule.INTERVAL_CHOICES,
        required=False,
    )

    next_at = serializers.DateTimeField(read_only=True)
    last_at = serializers.DateTimeField(read_only=True)
    status = serializers.CharField(read_only=True)


def validate_rotation_account(account):
    """
    Independently managed Linux and Windows local passwords.
    """

    platform = account.asset.platform

    if platform.type not in ("linux", "windows"):
        raise serializers.ValidationError({
            "enabled": "Scheduled rotation is not supported for this platform."
        })

    if platform.type == "windows":
        if os.getenv(
            "PAM_WINDOWS_AUTO_ROTATION_ENABLED", "false"
        ).lower() != "true":
            raise serializers.ValidationError({
                "enabled": "Windows automatic rotation is disabled."
            })

        if (
            platform.automation.change_secret_method
            != "change_secret_local_windows"
        ):
            raise serializers.ValidationError({
                "enabled": "Only Windows local password rotation is supported."
            })

        ports = list(
            account.asset.protocols.filter(
                name="winrm"
            ).values_list("port", flat=True)[:2]
        )

        if (
            len(ports) != 1
            or not ports[0]
            or not 1 <= int(ports[0]) <= 65535
        ):
            raise serializers.ValidationError({
                "enabled": (
                    "Windows automatic rotation requires "
                    "a valid WinRM protocol on the asset."
                )
            })

        username = account.username or ""

        if (
            not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", username)
            or username != username.strip()
        ):
            raise serializers.ValidationError({
                "enabled": "Unsupported Windows local account username."
            })

    if (
        not account.is_active
        or not account.asset.is_active
        or not account.secret_reset
        or account.secret_type != "password"
        or not account.has_secret
    ):
        raise serializers.ValidationError({
            "enabled": "Account is not eligible for password rotation."
        })

    if (
        account.follows_template
        or account.secret_has_save_to_vault
        or account.is_virtual()
        or account.is_ds_account()
    ):
        raise serializers.ValidationError({
            "enabled": "This credential type is not supported for scheduled rotation."
        })

    if ApplicationCredential.objects.filter(
        Q(account_id=account.pk)
        | Q(alternate_account_id=account.pk)
    ).exists():
        raise serializers.ValidationError({
            "enabled": "Account belongs to an application credential policy."
        })


def apply_schedule_settings(schedule, data, now=None):
    """Update schedule settings without changing account credentials."""

    now = now or timezone.now()

    enabled = data.get("enabled", schedule.enabled)

    interval = data.get(
        "interval_minutes",
        30 if enabled and not schedule.enabled
        else schedule.interval_minutes,
    )

    valid_intervals = {
        value
        for value, label
        in AccountAutoRotationSchedule.INTERVAL_CHOICES
    }

    if type(interval) is not int or interval not in valid_intervals:
        raise serializers.ValidationError({
            "interval_minutes": "Unsupported rotation interval."
        })

    if schedule.status == "needs_review" and enabled:
        raise serializers.ValidationError({
            "enabled": "Resolve the previous rotation before enabling."
        })

    if schedule.status in ("queued", "running"):
        if (
            interval != schedule.interval_minutes
            or (enabled and not schedule.enabled)
        ):
            raise serializers.ValidationError({
                "enabled": "A rotation is already in progress."
            })

    was_enabled = schedule.enabled
    interval_changed = interval != schedule.interval_minutes

    if (
        schedule.status == "failed"
        and enabled
        and not schedule.enabled
    ):
        schedule.status = "idle"

    schedule.enabled = enabled
    schedule.interval_minutes = interval

    if not enabled:
        schedule.next_at = None

    elif schedule.status in ("queued", "running"):
        pass

    elif not was_enabled or schedule.last_at is None:
        # Enabled with no next_at means an immediate rotation is due.
        schedule.next_at = None

    elif interval_changed and schedule.next_at is not None:
        schedule.next_at = (
            schedule.last_at + timedelta(minutes=interval)
        )

    return schedule


def save_rotation_settings(account, data):
    """Caller must hold the account row lock."""

    schedule, _ = (
        AccountAutoRotationSchedule.objects
        .select_for_update()
        .get_or_create(
            account=account,
            defaults={"interval_minutes": 30},
        )
    )

    was_enabled = schedule.enabled
    old_interval = schedule.interval_minutes

    apply_schedule_settings(schedule, data)

    if schedule.enabled:
        validate_rotation_account(account)

        if not was_enabled:
            from accounts.scheduled_rotation import account_allowed

            if not account_allowed(account):
                raise serializers.ValidationError({
                    "enabled": "Account is not eligible for automatic rotation."
                })

    schedule.save(update_fields=[
        "enabled",
        "interval_minutes",
        "next_at",
        "status",
    ])

    due = (
        schedule.next_at is None
        or schedule.next_at <= timezone.now()
    )

    if (
        schedule.enabled
        and schedule.status == "idle"
        and due
        and (
            not was_enabled
            or old_interval != schedule.interval_minutes
        )
    ):
        from accounts.tasks.scheduled_rotation import (
            scan_scheduled_password_rotations,
        )

        transaction.on_commit(
            lambda: scan_scheduled_password_rotations.delay(),
            robust=True,
        )

    return schedule
