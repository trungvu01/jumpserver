import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0018_connectivity_record"),
    ]

    operations = [
        migrations.CreateModel(
            name="AccountAutoRotationSchedule",
            fields=[
                (
                    "account",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        primary_key=True,
                        related_name="auto_rotation_schedule",
                        serialize=False,
                        to="accounts.account",
                    ),
                ),
                (
                    "enabled",
                    models.BooleanField(default=False),
                ),
                (
                    "interval_minutes",
                    models.PositiveIntegerField(
                        choices=[
                            (30, "30 minutes"),
                            (60, "1 hour"),
                            (480, "8 hours"),
                            (1440, "24 hours"),
                        ],
                        default=60,
                    ),
                ),
                (
                    "next_at",
                    models.DateTimeField(
                        blank=True,
                        null=True,
                    ),
                ),
                (
                    "last_at",
                    models.DateTimeField(
                        blank=True,
                        null=True,
                    ),
                ),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("idle", "Idle"),
                            ("queued", "Queued"),
                            ("running", "Running"),
                            ("failed", "Failed"),
                            ("needs_review", "Needs review"),
                        ],
                        default="idle",
                        max_length=16,
                    ),
                ),
            ],
            options={
                "indexes": [
                    models.Index(
                        fields=["enabled", "next_at"],
                        name="pam_acct_rot_due_idx",
                    ),
                ],
                "constraints": [
                    models.CheckConstraint(
                        condition=models.Q(
                            interval_minutes__in=(
                                30, 60, 480, 1440
                            )
                        ),
                        name="pam_acct_rot_interval_ck",
                    ),
                ],
            },
        ),
    ]
