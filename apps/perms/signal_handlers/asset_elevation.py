"""Revoke generated elevation grants on explicit source-policy mutations.

The runtime resolver also rechecks current scope. These hooks cover model
saves/deletes and native relation changes, not arbitrary SQL or bulk updates.
"""
from django.db import transaction
from django.db.models.signals import pre_save, post_save, post_delete, m2m_changed
from django.utils import timezone

from accounts.models import Account
from assets.models import Asset
from assets.models.asset.common import Protocol as AssetProtocol
from users.models import User
from django.dispatch import receiver

from orgs.utils import tmp_to_root_org
from perms.models import AssetPermission
from perms.models.asset_access_request import AssetAccessRequest


SECURITY_FIELDS = (
    'org_id', 'creator_user_id', 'accounts', 'protocols', 'actions',
    'date_start', 'date_expired', 'is_active', 'from_ticket',
    'elevation_request_id',
)


def revoke_records(using, **filters):
    with tmp_to_root_org(), transaction.atomic(using=using):
        records = AssetAccessRequest.objects.using(using).filter(
            status=AssetAccessRequest.Status.APPROVED,
            revoked_at__isnull=True,
            granted_authorization_id__isnull=False,
            **filters,
        )
        # Materialize before setting revoked_at: the queryset no longer matches
        # afterwards. Keep a permanent request marker even if is_active is reset.
        pairs = list(records.values_list('pk', 'granted_authorization_id'))
        if not pairs:
            return
        request_ids, grant_ids = zip(*pairs)
        AssetAccessRequest.objects.using(using).filter(
            pk__in=request_ids, revoked_at__isnull=True,
        ).update(revoked_at=timezone.now())
        AssetPermission.objects.using(using).filter(
            pk__in=grant_ids, elevation_request_id__isnull=False,
            is_active=True,
        ).update(is_active=False)


def revoke_source_grants(source_ids, using):
    if source_ids:
        revoke_records(using, source_authorization_id__in=source_ids)


@receiver(pre_save, sender=AssetPermission)
def revoke_on_source_edit(sender, instance, using, raw=False, update_fields=None, **kwargs):
    if raw or instance._state.adding:
        return
    fields = SECURITY_FIELDS if update_fields is None else tuple(
        field for field in SECURITY_FIELDS if field in update_fields
    )
    if not fields:
        return
    with tmp_to_root_org():
        old = sender.objects.using(using).filter(pk=instance.pk).values(*fields).first()
    def comparable(field, value):
        if field in ('org_id', 'creator_user_id', 'elevation_request_id'):
            return str(value) if value is not None else None
        return value

    if old is not None and any(
            comparable(field, old[field]) != comparable(field, getattr(instance, field))
            for field in fields):
        # Fail closed even if the following write fails. Does not modify the
        # source, nor ordinary permissions. Grant creation starts with no ID.
        instance._pam_revoke_after_save = True
        revoke_source_grants([instance.pk], using)
        if old.get('elevation_request_id') or instance.elevation_request_id:
            revoke_records(using, granted_authorization_id=instance.pk)


@receiver(post_save, sender=AssetPermission)
def revoke_after_source_edit(sender, instance, using, **kwargs):
    if not instance.__dict__.pop('_pam_revoke_after_save', False):
        return
    revoke_source_grants([instance.pk], using)
    revoke_records(using, granted_authorization_id=instance.pk)


@receiver(post_delete, sender=AssetPermission)
def revoke_on_source_delete(sender, instance, using, **kwargs):
    revoke_source_grants([instance.pk], using)
    if instance.elevation_request_id:
        revoke_records(using, granted_authorization_id=instance.pk)


@receiver(m2m_changed, sender=AssetPermission.users.through)
@receiver(m2m_changed, sender=AssetPermission.user_groups.through)
@receiver(m2m_changed, sender=AssetPermission.assets.through)
@receiver(m2m_changed, sender=AssetPermission.nodes.through)
def revoke_on_source_relation_change(sender, instance, action, reverse, pk_set, using, **kwargs):
    # Native relation APIs may emit post_remove manually, so handle that too.
    if action not in ('pre_remove', 'post_remove', 'pre_clear'):
        return
    if not reverse:
        source_ids = [instance.pk]
    elif pk_set is not None:
        source_ids = list(pk_set)
    else:
        related_field = next(field for field in sender._meta.fields
                             if field.is_relation and field.related_model is not AssetPermission)
        source_ids = list(sender.objects.using(using).filter(
            **{related_field.attname: instance.pk}
        ).values_list('assetpermission_id', flat=True))
    revoke_source_grants(source_ids, using)
    if source_ids:
        revoke_records(using, granted_authorization_id__in=source_ids)


@receiver(m2m_changed, sender=User.groups.through)
def revoke_on_group_membership_remove(sender, instance, action, reverse, pk_set, using, **kwargs):
    if action not in ('pre_remove', 'post_remove', 'pre_clear'):
        return
    with tmp_to_root_org():
        if reverse:
            group_ids = [instance.pk]
            user_ids = pk_set if pk_set is not None else list(
                sender.objects.using(using).filter(usergroup_id=instance.pk)
                .values_list('user_id', flat=True)
            )
        else:
            user_ids = [instance.pk]
            group_ids = pk_set if pk_set is not None else list(
                sender.objects.using(using).filter(user_id=instance.pk)
                .values_list('usergroup_id', flat=True)
            )
        source_ids = AssetPermission.user_groups.through.objects.using(using).filter(
            usergroup_id__in=group_ids,
        ).values_list('assetpermission_id', flat=True)
        revoke_records(using, requester_id__in=user_ids, source_authorization_id__in=source_ids)


@receiver(m2m_changed, sender=Asset.nodes.through)
def revoke_on_asset_node_change(sender, instance, action, reverse, pk_set, using, **kwargs):
    if action not in ('pre_add', 'pre_remove', 'post_remove', 'pre_clear'):
        return
    if pk_set is not None and not pk_set:
        return
    with tmp_to_root_org():
        if reverse:
            asset_ids = pk_set if pk_set is not None else list(
                sender.objects.using(using).filter(node_id=instance.pk)
                .values_list('asset_id', flat=True)
            )
        else:
            asset_ids = [instance.pk]
        # Only node-backed sources; direct-only sources remain unchanged.
        source_ids = AssetPermission.nodes.through.objects.using(using).values_list(
            'assetpermission_id', flat=True,
        )
        revoke_records(using, asset_id__in=asset_ids, source_authorization_id__in=source_ids)


# An account or protocol removed and then restored must not revive an
# approved elevation. Ordinary permissions are never modified here.
_RESOURCE_FIELDS = {
    Account: ('asset_id', 'org_id', 'username', 'secret_type', 'is_active'),
    Asset: ('org_id', 'is_active'),
    AssetProtocol: ('asset_id', 'name'),
}


def resource_filter(sender, old, instance):
    if sender is Account:
        return {'account_id': instance.pk}
    if sender is Asset:
        return {'asset_id': instance.pk}
    return {'asset_id': old['asset_id'], 'protocol': old['name']}


@receiver(pre_save, sender=Account)
@receiver(pre_save, sender=Asset)
@receiver(pre_save, sender=AssetProtocol)
def revoke_on_resource_edit(sender, instance, using, raw=False, **kwargs):
    if raw or instance._state.adding:
        return
    fields = _RESOURCE_FIELDS[sender]
    with tmp_to_root_org():
        old = sender.objects.using(using).filter(pk=instance.pk).values(*fields).first()
    if old is not None and any(str(old[field]) != str(getattr(instance, field)) for field in fields):
        filters = resource_filter(sender, old, instance)
        instance._pam_resource_revocation = filters
        revoke_records(using, **filters)


@receiver(post_save, sender=Account)
@receiver(post_save, sender=Asset)
@receiver(post_save, sender=AssetProtocol)
def revoke_after_resource_edit(sender, instance, using, **kwargs):
    filters = instance.__dict__.pop('_pam_resource_revocation', None)
    if filters:
        revoke_records(using, **filters)


@receiver(post_delete, sender=Account)
@receiver(post_delete, sender=Asset)
@receiver(post_delete, sender=AssetProtocol)
def revoke_on_resource_delete(sender, instance, using, **kwargs):
    old = {'asset_id': getattr(instance, 'asset_id', None), 'name': getattr(instance, 'name', None)}
    revoke_records(using, **resource_filter(sender, old, instance))
