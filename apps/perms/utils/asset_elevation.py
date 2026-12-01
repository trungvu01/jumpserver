"""Authorization-backed request scope helpers.

Not an API or grant service. Callers must supply generated permission IDs and
must separately validate the source creator, duration and review assignment.
"""
from collections import Counter

from accounts.const import AliasAccount
from accounts.models import Account
from django.utils import timezone
from assets.const import Protocol as ProtocolConst
from assets.models import Asset
from orgs.models import Organization
from orgs.utils import tmp_to_org
from perms.const import ActionChoices
from rbac.models import RoleBinding
from perms.utils.asset_perm import PermAssetDetailUtil
from perms.utils.permission import AssetPermissionUtil
from perms.utils.user_perm import AssetPermissionPermAssetUtil

CONNECT = int(ActionChoices.connect.value)
UPLOAD = int(ActionChoices.upload.value)
DOWNLOAD = int(ActionChoices.download.value)
COPY = int(ActionChoices.copy.value)
PASTE = int(ActionChoices.paste.value)
DELETE = int(ActionChoices.delete.value)
SHARE = int(ActionChoices.share.value)

# Protocol capabilities. SSH Share is a web-terminal action, not a new SSH protocol.
PROTOCOL_ACTIONS = {
    'ssh': CONNECT | SHARE,
    'sftp': CONNECT | UPLOAD | DOWNLOAD | DELETE,
    'rdp': CONNECT | UPLOAD | DOWNLOAD | COPY | PASTE | SHARE,
    'vnc': CONNECT | COPY | PASTE | SHARE,
}


def supported_actions(protocol, *, allow_web_share=False):
    mask = PROTOCOL_ACTIONS.get(protocol, 0)
    return mask if allow_web_share or protocol == "ssh" else mask & ~SHARE


def additional_actions(protocol, current, *, allow_web_share=False):
    return supported_actions(protocol, allow_web_share=allow_web_share) & ~current


def valid_additional_actions(protocol, current, requested, *, allow_web_share=False):
    """Validate a nonempty delta, never a replacement permission mask."""
    if type(current) is not int or current < 0:
        return False
    if type(requested) is not int or requested <= 0:
        return False
    allowed = additional_actions(protocol, current, allow_web_share=allow_web_share)
    if requested & ~allowed:
        return False
    # A request for other actions must explicitly include Connect when it
    # is not currently effective. Never add that bit silently at approval.
    return bool((current | requested) & CONNECT)


def source_allows_account(source, user, username):
    """Account scope is independent of action bits (including View-only).

    A source may authorize a new supported protocol but never a new account.
    Explicit exclusion wins over wildcard and dynamic-user aliases.
    """
    aliases = source.accounts or []
    return bool(username and '!' + username not in aliases and (
        username in aliases or AliasAccount.ALL in aliases or
        (AliasAccount.USER in aliases and username == user.username)
    ))


SYSTEM_ADMIN_ROLE_ID = '00000000-0000-0000-0000-000000000001'


def is_system_admin(user):
    if not user or not user.is_authenticated or not user.is_valid or user.is_service_account:
        return False
    return RoleBinding.objects_raw.filter(
        user_id=user.pk, scope='system', role_id=SYSTEM_ADMIN_ROLE_ID,
        role__scope='system', role__builtin=True,
    ).exists()


def is_requester(user, org_id):
    if not user or not user.is_authenticated or not user.is_valid:
        return False
    if user.is_service_account or user.is_superuser or is_system_admin(user):
        return False
    if str(org_id) == str(Organization.ROOT_ID):
        return False
    return user.orgs.filter(pk=org_id).exists()


class AssetElevationScope:
    """Fresh, org-scoped resolution using native authorization utilities.

    The caller must provide all generated elevation grant IDs in this org.
    Such grants count toward current actions, but cannot anchor another request.
    This class deliberately does not use UserPermAssetUtil's shared 15s caches.
    """

    def __init__(self, user, org_id, *, generated_permission_ids):
        if generated_permission_ids is None:
            raise ValueError('Generated grant IDs must be supplied explicitly')
        self.user = user
        self.org_id = str(org_id)
        self.generated_permission_ids = tuple(generated_permission_ids)

    def get_base_permission_ids(self):
        with tmp_to_org(self.org_id):
            if not is_requester(self.user, self.org_id):
                return ()
            return tuple(
                AssetPermissionUtil().get_permissions_for_user(self.user)
                .filter(org_id=self.org_id)
                .exclude(pk__in=self.generated_permission_ids)
                .filter(from_ticket=False)
                .values_list('pk', flat=True)
            )

    def get_assets(self):
        with tmp_to_org(self.org_id):
            ids = self.get_base_permission_ids()
            if not ids:
                return Asset.objects.none()
            assets = AssetPermissionPermAssetUtil(ids).get_all_assets()
            return assets.filter(org_id=self.org_id, is_active=True).order_by('id')

    def get_source_permissions(self, asset_id):
        with tmp_to_org(self.org_id):
            if not is_requester(self.user, self.org_id):
                return []
            asset = Asset.objects.filter(
                pk=asset_id, org_id=self.org_id, is_active=True,
            ).first()
            if asset is None:
                return []
            # Same direct/group/node resolution as the connection resolver.
            return list(
                AssetPermissionUtil().get_permissions_for_user_asset(self.user, asset)
                .filter(org_id=self.org_id)
                .exclude(pk__in=self.generated_permission_ids)
                .filter(from_ticket=False)
                .order_by('pk')
            )

    def get_account_protocol_scopes(self, asset_id, *, allow_web_share=False):
        """Return account-scoped choices, including fully granted disabled choices.

        Only real, active, directly attached accounts are included. A grant
        is username-based in native Autho, so ambiguous/reserved usernames
        must not be offered. No secret material is returned.
        """
        with tmp_to_org(self.org_id):
            sources = self.get_source_permissions(asset_id)
            if not sources:
                return []
            asset = Asset.objects.filter(
                pk=asset_id, org_id=self.org_id, is_active=True,
            ).first()
            if asset is None:
                return []
            direct = Account.objects.filter(org_id=self.org_id, asset_id=asset.pk)
            # Include inactive direct accounts and currently valid inherited
            # accounts in the ambiguity check. Recheck again before granting.
            identities = set(direct.values_list('pk', 'username'))
            identities.update(asset.all_valid_accounts.values_list('pk', 'username'))
            counts = Counter(username for _, username in identities)
            accounts = [
                account for account in direct.filter(is_active=True).only('id', 'username', 'secret_type')
                if account.username
                and not account.username.startswith(('@', '!', '%', 'jms_', 'js_'))
                and counts[account.username] == 1
            ]
            protocols = sorted(set(asset.protocols.values_list('name', flat=True)))
            from .asset_elevation_grant import base_connect_available, valid_grants_for_user_asset
            resolver = PermAssetDetailUtil(self.user, asset)
            options = []
            for protocol in protocols:
                supported = supported_actions(protocol, allow_web_share=allow_web_share)
                if not supported:
                    continue
                # Resolve each protocol separately; never OR masks across protocols.
                current = {
                    str(account.pk): account
                    for account in resolver.get_permed_accounts_for_user(protocol=protocol)
                }
                connect_grants = list(valid_grants_for_user_asset(
                    self.user, asset, resolver.user_asset_perms, protocol=protocol,
                ))
                matching = [perm for perm in resolver.user_asset_perms
                            if protocol in perm.protocols or 'all' in perm.protocols]
                secret_types = ProtocolConst.protocol_secret_types().get(protocol, [])
                for account in accounts:
                    if not secret_types or account.secret_type not in secret_types:
                        continue
                    account_sources = [source for source in sources
                                       if source_allows_account(source, self.user, account.username)]
                    if not account_sources:
                        continue
                    effective_account = current.get(str(account.pk))
                    effective = int(effective_account.actions) if effective_account is not None else 0
                    excluded = 0
                    for perm in matching:
                        if '!' + account.username in perm.accounts:
                            excluded |= int(perm.actions)
                    missing = additional_actions(protocol, effective, allow_web_share=allow_web_share) & ~excluded
                    # A temporary Connect can support a subsequent request, but
                    # its exact grant and lifetime must bound the new delta.
                    dependency = None
                    if effective & CONNECT and not base_connect_available(
                            self.user, asset, sources, protocol, account.username):
                        dependency = max((grant for grant in connect_grants
                                          if grant.actions & CONNECT and grant.accounts == [account.username]),
                                         key=lambda grant: grant.date_expired, default=None)
                        if dependency is None:
                            missing = 0
                    if not ((effective | missing) & CONNECT):
                        missing = 0
                    eligible_actions = missing
                    deadline_minutes = None
                    if dependency is not None:
                        deadline_minutes = max(0, int((dependency.date_expired - timezone.now()).total_seconds() // 60))
                        if deadline_minutes < 1:
                            missing = 0
                    for source in account_sources:
                        options.append({
                            'account_id': str(account.pk),
                            'account_username': account.username,
                            'protocol': protocol,
                            'source_authorization_id': str(source.pk),
                            'current_actions': effective & PROTOCOL_ACTIONS[protocol],
                            'supported_actions': PROTOCOL_ACTIONS[protocol],
                            'eligible_actions': eligible_actions,
                            'native_protocol_authorized': protocol in source.protocols or 'all' in source.protocols,
                            'requestable_actions': missing,
                            'connect_grant_id': str(dependency.pk) if dependency is not None else None,
                            'connect_max_duration_minutes': deadline_minutes,
                        })
            return sorted(options, key=lambda x: (x['account_username'], x['protocol'], x['account_id']))
