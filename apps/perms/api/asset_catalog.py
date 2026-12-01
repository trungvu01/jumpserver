from django.utils.cache import add_never_cache_headers
from django.utils.translation import gettext_lazy as _
from rest_framework import serializers, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import (
    APIException, NotFound, PermissionDenied,
)
from rest_framework.pagination import LimitOffsetPagination

from assets.models import Asset
from orgs.utils import current_org
from perms.utils.asset_elevation import is_requester, valid_additional_actions
from perms.utils.asset_elevation_review import scope_for, source_routes, eligible_creator
from perms.utils.asset_elevation_grant import approval_enabled, approve_request
from perms.const import ActionChoices
from perms.utils.asset_elevation_retry import (
    BUFFER_MINUTES, advertised_duration, duration_error, connect_window, retry_delta_valid,
)
from rbac.permissions import RBACPermission

__all__ = ['AssetCatalogViewSet']


VISIBLE_FIELDS = {
    'name',
    'address',
    'platform',
    'protocols',
}


class CatalogPolicyChanged(APIException):
    status_code = 409
    default_detail = _(
        'Asset authorization changed. Please refresh the asset list.'
    )
    default_code = 'catalog_policy_changed'


class AssetRequestPagination(LimitOffsetPagination):
    default_limit = 50
    max_limit = 100


class AssetCatalogSerializer(serializers.Serializer):

    id = serializers.UUIDField(read_only=True)
    display_name = serializers.CharField(read_only=True)
    name = serializers.CharField(read_only=True, required=False)
    address = serializers.CharField(read_only=True, required=False)
    platform = serializers.CharField(read_only=True, required=False)
    protocols = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
        required=False,
    )
    can_request = serializers.BooleanField(read_only=True)

    def to_representation(self, asset):
        asset_id = str(asset.pk)

        fields = self.context.get(
            'visible_fields', {}
        ).get(asset_id, set())

        data = {
            'id': asset_id,
            'display_name': (
                asset.name
                if 'name' in fields
                else f'Asset #{asset_id[:8]}'
            ),
            'can_request': False,
        }

        if 'name' in fields:
            data['name'] = asset.name

        if 'address' in fields:
            data['address'] = asset.address

        if 'platform' in fields:
            data['platform'] = asset.platform.name

        if 'protocols' in fields:
            data['protocols'] = sorted({
                protocol.name
                for protocol in asset.protocols.all()
            })

        return data


class AssetCatalogViewSet(viewsets.ReadOnlyModelViewSet):

    perm_model = Asset
    serializer_class = AssetCatalogSerializer
    permission_classes = [RBACPermission]
    pagination_class = AssetRequestPagination

    http_method_names = ['get', 'post', 'head', 'options']

    # Do not inherit generic asset search or ordering.
    filter_backends = []

    rbac_perms = {
        'list': 'perms.view_myassets',
        'retrieve': 'perms.view_myassets',
        'request_options': 'perms.view_myassets',
        'submit_access_request': 'perms.view_myassets',
        'my_requests': 'perms.view_myassets',
        'cancel_my_request': 'perms.view_myassets',
        'my_request_detail': 'perms.view_myassets',
        'rerequest': 'perms.view_myassets',
        'cancel_rerequest': 'perms.view_myassets',
        'review_requests': 'perms.review_assetaccessrequest',
        'review_request_detail': 'perms.review_assetaccessrequest',
        'review_request_decision': 'perms.review_assetaccessrequest',
    }

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)

        if current_org.is_root():
            raise PermissionDenied(
                _('Select a concrete organization.')
            )

        if self.action.startswith('review_'):
            if not eligible_creator(request.user, current_org.id):
                raise PermissionDenied()
        elif not is_requester(request.user, current_org.id):
            raise PermissionDenied()

    def finalize_response(
        self, request, response, *args, **kwargs
    ):
        response = super().finalize_response(
            request, response, *args, **kwargs
        )

        add_never_cache_headers(response)

        return response

    @property
    def elevation_scope(self):
        return scope_for(self.request.user, current_org.id)

    def get_queryset(self):
        if current_org.is_root():
            return Asset.objects.none()
        return self.elevation_scope.get_assets().select_related('platform').order_by('id')

    def get_visible_fields(self, assets):
        ids = [asset.pk for asset in assets]
        visible_ids = self.get_queryset().filter(pk__in=ids).values_list('pk', flat=True)
        return {str(pk): set(VISIBLE_FIELDS) for pk in visible_ids}

    def get_elevation_options(self, asset_id, *, scopes=None):
        routes = source_routes(self.request.user, current_org.id, asset_id)
        if not routes:
            return []
        if scopes is None:
            scopes = self.elevation_scope.get_account_protocol_scopes(asset_id)
        route_by_id = {route['source_authorization_id']: route for route in routes}
        options = []
        for scope in scopes:
            route = route_by_id.get(scope['source_authorization_id'])
            if route is None:
                continue
            option = {**scope, **route}
            deadline = option['connect_max_duration_minutes']
            source_minutes = option['max_duration_minutes']
            option['source_max_duration_minutes'] = source_minutes
            option['hard_max_duration_minutes'] = min(source_minutes, deadline) if deadline is not None else source_minutes
            option['max_duration_minutes'] = advertised_duration(source_minutes, deadline)
            if option['max_duration_minutes'] < 1:
                option['requestable_actions'] = 0
            options.append(option)
        return options

    def serialize_assets(self, assets, many=True):
        items = list(assets) if many else [assets]

        visible_fields = self.get_visible_fields(items)

        # A missing asset entry means that its authorization is no longer valid.
        unauthorized = [
            asset.pk
            for asset in items
            if str(asset.pk) not in visible_fields
        ]

        if unauthorized:
            if not many:
                raise NotFound()

            # Do not return a stale page or stale count when
            # visibility changed during request processing.
            raise CatalogPolicyChanged()

        context = {
            **self.get_serializer_context(),
            'visible_fields': visible_fields,
        }

        serializer = self.get_serializer(
            items if many else assets,
            many=many,
            context=context,
        )

        return serializer.data

    def filter_catalog_search(self, queryset, request):
        from django.db.models import Q
        from rest_framework.exceptions import ValidationError
        fields = {'name': 'name', 'address': 'address', 'platform': 'platform__name', 'protocol': 'protocols__name'}
        def predicate(field, value, lookup):
            return Q(pk__in=Asset.objects.filter(org_id=current_org.id, **{
                fields[field] + '__' + lookup: value
            }).values('pk'))
        for field in fields:
            for suffix, lookup in (('', 'iexact'), ('__exact', 'iexact'), ('__icontains', 'icontains'),
                                   ('__startswith', 'istartswith'), ('__in', 'iexact'),
                                   ('__icontains_any', 'icontains'), ('__icontains_all', 'icontains')):
                for raw in request.query_params.getlist(field + suffix) + request.query_params.getlist(field + suffix + '[]'):
                    if len(raw) > 512:
                        raise ValidationError('Search value too long.')
                    values = [v.strip() for v in raw.split(',') if v.strip()] if suffix in (
                        '__in', '__icontains_any', '__icontains_all') else [raw.strip()]
                    if not values or not any(values):
                        continue
                    if suffix == '__icontains_all':
                        for value in values:
                            queryset = queryset.filter(predicate(field, value, lookup))
                    else:
                        condition = Q(pk__in=[])
                        for value in values:
                            condition |= predicate(field, value, lookup)
                        queryset = queryset.filter(condition)
        for raw in request.query_params.getlist('search'):
            if len(raw) > 512:
                raise ValidationError('Search value too long.')
            for batch in raw.split(','):
                condition = Q(pk__in=[])
                for term in (v.strip() for v in batch.split('|') if v.strip()):
                    for field in fields:
                        condition |= predicate(field, term, 'icontains')
                if batch.strip():
                    queryset = queryset.filter(condition)
        return queryset

    def list(self, request, *args, **kwargs):
        queryset = self.filter_catalog_search(self.get_queryset(), request)
        page = self.paginate_queryset(queryset)

        return self.get_paginated_response(
            self.serialize_assets(page)
        )

    def retrieve(self, request, *args, **kwargs):
        from rest_framework.response import Response

        asset = self.get_object()

        return Response(
            self.serialize_assets(asset, many=False)
        )

    @action(
        detail=True,
        methods=['get'],
        url_path='request-options',
    )
    def request_options(self, request, *args, **kwargs):
        from rest_framework.response import Response

        asset = self.get_object()

        scopes = self.elevation_scope.get_account_protocol_scopes(asset.pk)
        options = self.get_elevation_options(asset.pk, scopes=scopes)
        # Display current permissions independently of creator eligibility or requestability.
        current = {}
        for scope in scopes:
            if not scope['native_protocol_authorized'] and not scope['current_actions']:
                continue
            key = (scope['account_id'], scope['protocol'])
            current[key] = {name: scope[name] for name in (
                'account_id', 'account_username', 'protocol', 'current_actions', 'supported_actions')}

        # Recheck visibility before disclosing request options.
        if not self.get_queryset().filter(pk=asset.pk).exists():
            raise NotFound()

        return Response({
            'submission_enabled': any(option['requestable_actions'] for option in options),
            'action_tree': ActionChoices.tree(),
            'options': options,
            'current_permissions': list(current.values()),
            'connect_buffer_minutes': BUFFER_MINUTES,
        })

    @action(
        detail=True,
        methods=['post'],
        url_path='access-requests',
    )
    def submit_access_request(self, request, *args, **kwargs):
        from django.db import transaction
        from rest_framework.exceptions import ValidationError
        from rest_framework.response import Response

        from perms.models.asset_access_request import AssetAccessRequest
        from perms.serializers.asset_access_request import (
            AssetAccessRequestSubmitSerializer,
            AssetAccessRequestReadSerializer,
        )

        asset = self.get_object()

        serializer = AssetAccessRequestSubmitSerializer(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)

        values = serializer.validated_data

        org_id = current_org.id
        account_id = str(values['account_id'])

        protocol = values['protocol']
        actions = values['actions']
        duration = values['duration_minutes']

        with transaction.atomic():

            options = self.get_elevation_options(asset.pk)
            matching = next((option for option in options
                if option['account_id'] == account_id
                and option['protocol'] == protocol
                and option['source_authorization_id'] == str(values['source_authorization_id'])
                and valid_additional_actions(protocol, option['current_actions'], actions)
                and not (actions & ~option['eligible_actions'])), None)
            if matching is None:
                # An existing Connect may have expired since the form opened.
                same_scope = next((option for option in options if
                    option['account_id'] == account_id and option['protocol'] == protocol
                    and option['source_authorization_id'] == str(values['source_authorization_id'])), None)
                if (same_scope and not actions & ActionChoices.connect
                        and not same_scope['current_actions'] & ActionChoices.connect
                        and same_scope['eligible_actions'] & ActionChoices.connect
                        and not actions & ~same_scope['eligible_actions']):
                    raise duration_error('connect_window', 0)
                raise ValidationError('Requested access is no longer permitted.')
            remaining = matching['connect_max_duration_minutes']
            if remaining is not None and duration > remaining:
                raise duration_error('connect_window', remaining)
            if duration > matching['source_max_duration_minutes']:
                raise duration_error('source_window', matching['source_max_duration_minutes'])
            if not self.get_queryset().filter(pk=asset.pk).exists():
                raise NotFound()

            access_request, created = (
                AssetAccessRequest.objects.get_or_create(
                    org_id=org_id,
                    requester_id=request.user.pk,
                    client_request_id=values['client_request_id'],

                    defaults={
                        'asset_id': asset.pk,
                        'account_id': values['account_id'],

                        'account_username':
                            matching['account_username'],

                        'protocol': protocol,
                        'actions': actions,
                        'duration_minutes': duration,
                        'reason': values['reason'],

                        'source_authorization_id': values['source_authorization_id'],
                        'approver_user_id': matching['approver_user_id'],
                        'connect_grant_id': matching['connect_grant_id'],
                    }
                )
            )

            if not created:
                same_request = (
                    str(access_request.asset_id) == str(asset.pk)
                    and str(access_request.account_id) == account_id
                    and access_request.source_authorization_id == values['source_authorization_id']
                    and access_request.protocol == protocol
                    and access_request.actions == actions
                    and access_request.duration_minutes == duration
                    and access_request.reason == values['reason']
                )

                if not same_request:
                    raise ValidationError(
                        'Request identifier has already been used.'
                    )

        return Response(
            AssetAccessRequestReadSerializer(
                access_request
            ).data,
            status=201 if created else 200,
        )

    def filter_request_search(self, queryset, request, review=False):
        from django.db.models import Q
        from users.models import User
        from perms.models.asset_access_request import AssetAccessRequest
        from rest_framework.exceptions import ValidationError

        assets = Asset.objects.filter(org_id=current_org.id) if review else self.get_queryset()
        users = User.objects.all() if review else User.objects.filter(pk=request.user.pk)
        # Text search may only use metadata that the corresponding list can expose.
        def predicate(field, value, lookup):
            if field == 'asset_name':
                return Q(asset_id__in=assets.filter(**{'name__' + lookup: value}).values('pk'))
            if field == 'user':
                return Q(requester_id__in=users.filter(Q(**{'username__' + lookup: value}) |
                         Q(**{'name__' + lookup: value})).values('pk'))
            return Q(**{field + '__' + lookup: value})

        for field in ('status', 'protocol', 'asset_name', 'user'):
            for suffix, lookup in (('', 'iexact'), ('__exact', 'iexact'), ('__icontains', 'icontains'),
                                   ('__startswith', 'istartswith'), ('__in', 'iexact'),
                                   ('__icontains_any', 'icontains'), ('__icontains_all', 'icontains')):
                for raw in (request.query_params.getlist(field + suffix)
                            + request.query_params.getlist(field + suffix + "[]")):
                    if len(raw) > 512:
                        raise ValidationError('Search value too long.')
                    values = [v.strip() for v in raw.split(',') if v.strip()] if suffix in (
                        '__in', '__icontains_any', '__icontains_all') else [raw.strip()]
                    if not values:
                        continue
                    if field == 'status' and any(v.lower() not in AssetAccessRequest.Status.values for v in values):
                        raise ValidationError('Invalid status.')
                    if suffix == '__icontains_all':
                        for value in values:
                            queryset = queryset.filter(predicate(field, value, lookup))
                    else:
                        condition = Q(pk__in=[])
                        for value in values:
                            condition |= predicate(field, value, lookup)
                        queryset = queryset.filter(condition)
        # TagSearch encodes AND batches with comma and OR terms with pipe.
        for raw in request.query_params.getlist('search'):
            if len(raw) > 512:
                raise ValidationError('Search value too long.')
            for batch in raw.split(','):
                condition = Q(pk__in=[])
                for term in (v.strip() for v in batch.split('|') if v.strip()):
                    for field in ('asset_name', 'user', 'status', 'protocol'):
                        condition |= predicate(field, term, 'icontains')
                if batch.strip():
                    queryset = queryset.filter(condition)
        return queryset

    @action(
        detail=False,
        methods=['get'],
        url_path='my-requests',
    )
    def my_requests(self, request, *args, **kwargs):
        from rest_framework.response import Response

        from perms.models.asset_access_request import AssetAccessRequest
        from perms.serializers.asset_access_request import (
            AssetAccessRequestReadSerializer,
        )

        if not is_requester(request.user, current_org.id):
            raise PermissionDenied()

        queryset = AssetAccessRequest.objects.filter(
            org_id=current_org.id,
            requester_id=request.user.pk,
        )

        from uuid import UUID
        from rest_framework.exceptions import ValidationError

        asset_id = request.query_params.get('asset_id')

        if asset_id is not None:
            try:
                asset_id = UUID(asset_id)
            except (ValueError, TypeError, AttributeError):
                raise ValidationError({
                    'asset_id': 'Invalid asset identifier.'
                })

            queryset = queryset.filter(asset_id=asset_id)

        scoped = queryset
        queryset = self.filter_request_search(queryset, request)

        if request.query_params.get('count_only') == '1':
            return Response({
                'count': queryset.count(),
            })

        if request.query_params.get('tree') == '1':
            return self.tree_history(scoped, queryset, self.serialize_request_history)
        page = self.paginate_queryset(queryset)

        if page is not None:
            return self.get_paginated_response(
                self.serialize_request_history(page)
            )

        return Response(
            self.serialize_request_history(queryset)
        )

    def tree_history(self, scoped, matching, serializer):
        from django.db.models import Q
        from rest_framework.response import Response
        roots = scoped.filter(parent_request_id__isnull=True).filter(
            Q(pk__in=matching.values('pk')) | Q(pk__in=matching.values('parent_request_id'))
        ).order_by('-date_created', '-pk')
        page = self.paginate_queryset(roots)
        rows = serializer(page if page is not None else roots)
        children = serializer(matching.filter(parent_request_id__in=[row['id'] for row in rows]))
        by_parent = {str(row['parent_request_id']): row for row in children}
        for row in rows:
            child = by_parent.get(str(row['id']))
            if child:
                row['children'] = [child]
        return self.get_paginated_response(rows) if page is not None else Response(rows)

    def serialize_request_history(self, records):
        from perms.serializers.asset_access_request import (
            AssetAccessRequestReadSerializer,
        )

        records = list(records)

        if not records:
            return []

        asset_ids = {
            record.asset_id
            for record in records
        }

        assets = list(
            self.get_queryset().filter(
                pk__in=asset_ids
            )
        )

        visible_fields = self.get_visible_fields(assets)

        names = {
            str(asset.pk): asset.name
            for asset in assets
            if 'name' in visible_fields.get(
                str(asset.pk), set()
            )
        }

        data = AssetAccessRequestReadSerializer(
            records, many=True
        ).data

        visible_asset_ids = {str(asset.pk) for asset in assets}

        from accounts.models import Account
        visible_accounts = {
            (str(pk), str(asset_id), username)
            for pk, asset_id, username in Account.objects.filter(
                org_id=current_org.id, is_active=True,
                asset_id__in=visible_asset_ids,
                pk__in={record.account_id for record in records},
            ).values_list('pk', 'asset_id', 'username')
        }

        from perms.models.asset_access_request import AssetAccessRequest
        retried = set(AssetAccessRequest.objects.filter(
            org_id=current_org.id, requester_id=self.request.user.pk,
            parent_request_id__in=[record.pk for record in records],
        ).values_list('parent_request_id', flat=True))
        for record, row in zip(records, data):
            row['can_rerequest'] = bool(record.rerequest_allowed and record.status == 'rejected'
                                       and record.pk not in retried and not record.parent_request_id)
            asset_id = str(record.asset_id)
            account_id = str(record.account_id)

            row['asset_display_name'] = names.get(
                asset_id,
                f'Asset #{asset_id[:8]}',
            )

            account_visible = (
                (account_id, asset_id, record.account_username) in visible_accounts
                and bool(record.account_username)
                and not record.account_username.startswith(('@', '!', '%', 'jms_', 'js_'))
            )

            row['account_display_name'] = (
                record.account_username
                if account_visible
                else None
            )

        return data

    @action(
        detail=False,
        methods=['post'],
        url_path=(
            r'my-requests/'
            r'(?P<request_id>[0-9a-fA-F-]{36})/cancel'
        ),
        url_name='cancel-my-request',
    )
    def cancel_my_request(
        self, request, request_id=None, *args, **kwargs
    ):
        from uuid import UUID
        from django.db import transaction
        from rest_framework.response import Response
        from perms.models.asset_access_request import (
            AssetAccessRequest,
        )

        if not is_requester(request.user, current_org.id):
            raise PermissionDenied()

        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()

        with transaction.atomic():
            record = (
                AssetAccessRequest.objects
                .select_for_update()
                .filter(
                    pk=request_id,
                    org_id=current_org.id,
                    requester_id=request.user.pk,
                )
                .first()
            )

            if record is None:
                raise NotFound()

            if record.status == AssetAccessRequest.Status.CANCELLED:
                return Response({
                    'id': str(record.pk),
                    'status': record.status,
                })

            if record.status != AssetAccessRequest.Status.PENDING:
                return Response({
                    'detail': 'Only pending requests can be cancelled.'
                }, status=409)

            record.status = AssetAccessRequest.Status.CANCELLED

            record.save(
                update_fields=['status', 'date_updated']
            )

        return Response({
            'id': str(record.pk),
            'status': record.status,
        })

    @action(
        detail=False,
        methods=['get'],
        url_path=r'my-requests/(?P<request_id>[0-9a-fA-F-]{36})',
        url_name='my-request-detail',
    )
    def my_request_detail(self, request, request_id=None, *args, **kwargs):
        from uuid import UUID
        from rest_framework.response import Response
        from perms.models.asset_access_request import AssetAccessRequest

        if not is_requester(request.user, current_org.id):
            raise PermissionDenied()

        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()

        record = AssetAccessRequest.objects.filter(
            pk=request_id,
            org_id=current_org.id,
            requester_id=request.user.pk,
        ).first()

        if record is None:
            raise NotFound()

        return Response(self.serialize_request_history([record])[0])

    def get_review_queryset(self):
        from perms.models.asset_access_request import AssetAccessRequest
        reviewer = self.request.user
        org_id = current_org.id
        if not eligible_creator(reviewer, org_id):
            raise PermissionDenied()
        # Preserve review history assigned to this creator, but never let a
        # legacy visibility-based request enter the new review queue.
        return AssetAccessRequest.objects.filter(
            org_id=org_id, approver_user_id=reviewer.pk,
            source_authorization_id__isnull=False,
        ).exclude(requester_id=reviewer.pk)

    def serialize_review_requests(self, records):
        from assets.models import Asset
        from users.models import User
        from perms.serializers.asset_access_request import (
            AssetAccessRequestReadSerializer,
        )

        records = list(records)

        assets = dict(
            Asset.objects.filter(
                org_id=current_org.id,
                pk__in={record.asset_id for record in records},
            ).values_list('id', 'name')
        )

        users = dict(
            User.objects.filter(
                pk__in={record.requester_id for record in records},
            ).values_list('id', 'username')
        )

        data = AssetAccessRequestReadSerializer(
            records, many=True
        ).data

        for record, row in zip(records, data):
            row['asset_display_name'] = assets.get(
                record.asset_id,
                f'Asset #{str(record.asset_id)[:8]}',
            )

            # Explicit reviewer permission allows viewing submitted
            # request metadata, not passwords or private keys.
            row['account_display_name'] = record.account_username

            row['approval_enabled'] = approval_enabled()
            row['requester_display_name'] = users.get(
                record.requester_id,
                f'User #{str(record.requester_id)[:8]}',
            )

        return data

    @action(
        detail=False,
        methods=['get'],
        url_path='review-requests',
    )
    def review_requests(self, request, *args, **kwargs):
        from rest_framework.exceptions import ValidationError
        from rest_framework.response import Response
        from perms.models.asset_access_request import AssetAccessRequest

        scoped = self.get_review_queryset()
        queryset = self.filter_request_search(scoped, request, review=True)
        if request.query_params.get('tree') == '1':
            return self.tree_history(scoped, queryset, self.serialize_review_requests)

        page = self.paginate_queryset(queryset)

        if page is not None:
            return self.get_paginated_response(
                self.serialize_review_requests(page)
            )

        return Response(self.serialize_review_requests(queryset))

    @action(
        detail=False,
        methods=['get'],
        url_path=r'review-requests/(?P<request_id>[0-9a-fA-F-]{36})',
        url_name='review-request-detail',
    )
    def review_request_detail(self, request, request_id=None, *args, **kwargs):
        from uuid import UUID
        from rest_framework.response import Response

        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()

        record = self.get_review_queryset().filter(
            pk=request_id,
        ).first()

        if record is None:
            raise NotFound()

        return Response(self.serialize_review_requests([record])[0])

    @action(
        detail=False,
        methods=['post'],
        url_path=(
            r'review-requests/'
            r'(?P<request_id>[0-9a-fA-F-]{36})/decision'
        ),
        url_name='review-request-decision',
    )
    def review_request_decision(self, request, request_id=None, *args, **kwargs):
        from uuid import UUID
        from django.db import transaction
        from django.utils import timezone
        from rest_framework.exceptions import ValidationError
        from rest_framework.response import Response
        from perms.models.asset_access_request import AssetAccessRequest

        class DecisionSerializer(serializers.Serializer):
            decision = serializers.ChoiceField(
                choices=['approve', 'reject']
            )
            rerequest = serializers.BooleanField(required=False, default=False)
            reason = serializers.CharField(
                max_length=1000,
                allow_blank=True,
                required=False,
                default='',
                trim_whitespace=True,
            )

        serializer = DecisionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        decision = serializer.validated_data['decision']
        reason = serializer.validated_data['reason']

        if decision == 'reject' and not reason:
            raise ValidationError({
                'reason': 'A rejection reason is required.'
            })

        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()

        with transaction.atomic():
            record = (
                self.get_review_queryset()
                .select_for_update()
                .filter(pk=request_id)
                .first()
            )

            if record is None:
                raise NotFound()

            if record.status != AssetAccessRequest.Status.PENDING:
                return Response({
                    'detail': 'Request is no longer pending.'
                }, status=409)

            if decision == 'approve':
                if not approval_enabled():
                    raise ValidationError('Authorization grant is not enabled.')
                record = approve_request(record.pk, request.user, current_org.id, reason=reason)
                return Response({
                    'id': str(record.pk),
                    'status': record.status,
                    'decision_reason': record.decision_reason,
                    'granted_authorization_id': str(record.granted_authorization_id),
                    'authorization_granted': True,
                })
            if not eligible_creator(request.user, current_org.id):
                raise NotFound()
            if serializer.validated_data['rerequest']:
                if record.parent_request_id or record.actions & ActionChoices.connect:
                    raise ValidationError('Only a late dependent request can be retried.')
                option = self.retry_scope(record)
                if connect_window(record, option) is None:
                    raise ValidationError('Re-request is only available when the temporary Connect window no longer fits.')
                if not retry_delta_valid(record.protocol, option['current_actions'], record.actions | ActionChoices.connect, option):
                    raise ValidationError('The retry is no longer within the authorized scope.')
                record.rerequest_allowed = True
            record.status = AssetAccessRequest.Status.REJECTED

            record.decided_by_id = request.user.pk
            record.decided_at = timezone.now()
            record.decision_reason = reason

            record.save(update_fields=[
                'status',
                'decided_by_id',
                'decided_at',
                'decision_reason',
                'rerequest_allowed',
                'date_updated',
            ])

        return Response({
            'id': str(record.pk),
            'status': record.status,
            'decision_reason': record.decision_reason,
            'authorization_granted': False,
        })

    @action(detail=False, methods=['post'],
            url_path=r'my-requests/(?P<request_id>[0-9a-fA-F-]{36})/cancel-re-request',
            url_name='cancel-rerequest')
    def cancel_rerequest(self, request, request_id=None, *args, **kwargs):
        from uuid import UUID
        from django.db import transaction
        from rest_framework.response import Response
        from perms.models.asset_access_request import AssetAccessRequest

        if not is_requester(request.user, current_org.id):
            raise PermissionDenied()
        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()
        with transaction.atomic():
            # Same parent row lock as rerequest(): cancel and send cannot race.
            parent = AssetAccessRequest.objects.select_for_update().filter(
                pk=request_id, org_id=current_org.id, requester_id=request.user.pk,
                status=AssetAccessRequest.Status.REJECTED,
                parent_request_id__isnull=True,
            ).first()
            if parent is None:
                raise NotFound()
            if AssetAccessRequest.objects.filter(
                parent_request_id=parent.pk, org_id=parent.org_id,
                requester_id=parent.requester_id,
            ).exists():
                return Response({'detail': 'A re-request has already been submitted.'}, status=409)
            if parent.rerequest_allowed:
                parent.rerequest_allowed = False
                parent.save(update_fields=['rerequest_allowed', 'date_updated'])
            return Response({'id': str(parent.pk), 'status': parent.status,
                             'can_rerequest': False, 'rerequest_allowed': False})

    def retry_scope(self, record):
        from users.models import User
        from perms.models import AssetPermission
        from perms.utils.asset_elevation_grant import account_matches_record
        user = User.objects.filter(pk=record.requester_id).first()
        if not user or not is_requester(user, record.org_id):
            return None
        asset = Asset.objects.filter(pk=record.asset_id, org_id=record.org_id, is_active=True).first()
        source = AssetPermission.objects.select_for_update().filter(
            pk=record.source_authorization_id, org_id=record.org_id,
            creator_user_id=record.approver_user_id, from_ticket=False,
        ).valid().first()
        if asset is None or source is None or not account_matches_record(asset, record):
            return None
        routes = source_routes(user, record.org_id, record.asset_id)
        route = next((r for r in routes if r['source_authorization_id'] == str(source.pk)), None)
        if route is None or route['approver_user_id'] != str(record.approver_user_id):
            return None
        scope = scope_for(user, record.org_id)
        option = next((item for item in scope.get_account_protocol_scopes(asset.pk)
                       if item['source_authorization_id'] == str(source.pk)
                       and item['account_id'] == str(record.account_id)
                       and item['account_username'] == record.account_username
                       and item['protocol'] == record.protocol), None)
        return {**option, **route} if option else None

    @action(detail=False, methods=['post'],
            url_path=r'my-requests/(?P<request_id>[0-9a-fA-F-]{36})/re-request',
            url_name='rerequest')
    def rerequest(self, request, request_id=None, *args, **kwargs):
        from uuid import UUID, uuid4
        from django.db import transaction
        from rest_framework.exceptions import ValidationError
        from rest_framework.response import Response
        from perms.models.asset_access_request import AssetAccessRequest
        from perms.serializers.asset_access_request import AssetAccessRequestReadSerializer
        try:
            request_id = UUID(request_id)
        except (ValueError, TypeError, AttributeError):
            raise NotFound()
        with transaction.atomic():
            parent = AssetAccessRequest.objects.select_for_update().filter(
                pk=request_id, org_id=current_org.id, requester_id=request.user.pk,
                status=AssetAccessRequest.Status.REJECTED, rerequest_allowed=True,
                parent_request_id__isnull=True,
            ).first()
            if parent is None:
                raise NotFound()
            existing = AssetAccessRequest.objects.filter(parent_request_id=parent.pk, org_id=parent.org_id,
                                                         requester_id=parent.requester_id).first()
            if existing is not None:
                return Response(AssetAccessRequestReadSerializer(existing).data)
            option = self.retry_scope(parent)
            actions = int(parent.actions | ActionChoices.connect)
            if (option is None or not retry_delta_valid(parent.protocol, option['current_actions'], actions, option)):
                raise ValidationError('Retry permissions changed; create a normal new request.')
            if parent.duration_minutes > option['max_duration_minutes']:
                raise duration_error('source_window', option['max_duration_minutes'])
            child = AssetAccessRequest.objects.create(
                org_id=parent.org_id, requester_id=parent.requester_id,
                asset_id=parent.asset_id, account_id=parent.account_id,
                account_username=parent.account_username, protocol=parent.protocol,
                source_authorization_id=parent.source_authorization_id, approver_user_id=parent.approver_user_id,
                actions=actions, duration_minutes=parent.duration_minutes, reason=parent.reason,
                client_request_id=uuid4(), parent_request_id=parent.pk,
            )
            return Response(AssetAccessRequestReadSerializer(child).data, status=201)
