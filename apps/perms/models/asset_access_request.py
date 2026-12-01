import uuid

from django.db import models
from django.utils.translation import gettext_lazy as _


class AssetAccessRequest(models.Model):

    class Status(models.TextChoices):
        PENDING = 'pending', _('Pending')
        CANCELLED = 'cancelled', _('Cancelled')
        APPROVED = 'approved', _('Approved')
        REJECTED = 'rejected', _('Rejected')

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )

    org_id = models.UUIDField(db_index=True)
    requester_id = models.UUIDField(db_index=True)

    asset_id = models.UUIDField()
    account_id = models.UUIDField()

    account_username = models.CharField(max_length=255)

    protocol = models.CharField(max_length=32)
    actions = models.PositiveIntegerField()
    duration_minutes = models.PositiveIntegerField()

    reason = models.TextField(max_length=1000)

    # Retained for audit of legacy requests. New requests never use policy IDs.
    matched_policy_ids = models.JSONField(default=list)
    source_authorization_id = models.UUIDField(null=True, blank=True, db_index=True)
    approver_user_id = models.UUIDField(null=True, blank=True, db_index=True)
    granted_authorization_id = models.UUIDField(null=True, blank=True, unique=True)
    revoked_at = models.DateTimeField(null=True, blank=True, editable=False)
    connect_grant_id = models.UUIDField(null=True, blank=True, editable=False)

    # A single explicit retry per rejected original, preserving history.
    parent_request_id = models.UUIDField(null=True, blank=True, unique=True, editable=False)
    rerequest_allowed = models.BooleanField(default=False, editable=False)

    client_request_id = models.UUIDField()

    status = models.CharField(
        max_length=32,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )

    decided_by_id = models.UUIDField(null=True, blank=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    decision_reason = models.TextField(max_length=1000, blank=True, default='')

    date_created = models.DateTimeField(auto_now_add=True)
    date_updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-date_created']

        permissions = [
            ('review_assetaccessrequest', _('Review asset access requests')),
        ]

        constraints = [
            models.UniqueConstraint(
                fields=[
                    'org_id',
                    'requester_id',
                    'client_request_id',
                ],
                name='uniq_asset_request_client_id',
            ),
        ]

        indexes = [
            models.Index(
                fields=['org_id', 'requester_id', 'status'],
                name='pam_req_owner_status_idx',
            ),
            models.Index(
                fields=['org_id', 'approver_user_id', 'status'],
                name='pam_req_reviewer_status_idx',
            ),
            models.Index(
                fields=['requester_id', 'asset_id', 'status'],
                name='pam_req_asset_grant_idx',
            ),
        ]

    def __str__(self):
        return str(self.pk)
