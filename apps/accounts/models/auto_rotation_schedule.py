from django.db import models
from django.utils.translation import gettext_lazy as _

__all__ = ["AccountAutoRotationSchedule"]


class AccountAutoRotationSchedule(models.Model):

    INTERVAL_CHOICES = (
        (30, _("30 minutes")),
        (60, _("1 hour")),
        (480, _("8 hours")),
        (1440, _("24 hours")),
    )

    STATUS_CHOICES = (
        ("idle", _("Idle")),
        ("queued", _("Queued")),
        ("running", _("Running")),
        ("failed", _("Failed")),
        ("needs_review", _("Needs review")),
    )

    account = models.OneToOneField(
        "accounts.Account",
        primary_key=True,
        related_name="auto_rotation_schedule",
        on_delete=models.CASCADE,
    )

    enabled = models.BooleanField(default=False)

    interval_minutes = models.PositiveIntegerField(
        choices=INTERVAL_CHOICES,
        default=60,
    )

    next_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    last_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default="idle",
    )

    execution_id = models.UUIDField(
        null=True,
        blank=True,
    )

    dispatch_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    class Meta:
        indexes = [
            models.Index(
                fields=["enabled", "next_at"],
                name="pam_acct_rot_due_idx",
            ),
        ]

        constraints = [
            models.CheckConstraint(
                condition=models.Q(
                    interval_minutes__in=(30, 60, 480, 1440)
                ),
                name="pam_acct_rot_interval_ck",
            ),
        ]
