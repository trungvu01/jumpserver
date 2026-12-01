"""Resolve creator-bound request routes; never infer ownership from display names."""
from django.utils import timezone
from orgs.utils import tmp_to_org
from perms.models.asset_access_request import AssetAccessRequest
from perms.utils.asset_elevation import AssetElevationScope, is_system_admin, is_requester
from users.models import User

REVIEW_PERMISSION = 'perms.review_assetaccessrequest'


def generated_ids(org_id):
    return AssetAccessRequest.objects.filter(org_id=org_id).exclude(
        granted_authorization_id=None,
    ).values_list('granted_authorization_id', flat=True)


def scope_for(user, org_id):
    return AssetElevationScope(user, org_id, generated_permission_ids=generated_ids(org_id))


def eligible_creator(user, org_id):
    with tmp_to_org(org_id):
        return bool(is_system_admin(user) and user.has_perm(REVIEW_PERMISSION)
                    and user.orgs.filter(pk=org_id).exists())


def source_routes(requester, org_id, asset_id):
    if not is_requester(requester, org_id):
        return []
    with tmp_to_org(org_id):
        sources = scope_for(requester, org_id).get_source_permissions(asset_id)
        users = User.objects.in_bulk({s.creator_user_id for s in sources if s.creator_user_id})
        eligible = {pk for pk, user in users.items()
                    if pk != requester.pk and eligible_creator(user, org_id)}
        now = timezone.now()
        return [
            {'source_authorization_id': str(source.pk),
             'source_authorization_name': source.name,
             'approver_user_id': str(source.creator_user_id),
             'approver_display_name': users[source.creator_user_id].name,
             'max_duration_minutes': min(2147483647, int((source.date_expired - now).total_seconds() // 60))}
            for source in sources if source.creator_user_id in eligible
            and (source.date_expired - now).total_seconds() >= 60
        ]
