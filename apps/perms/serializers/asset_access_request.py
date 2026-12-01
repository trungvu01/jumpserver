from rest_framework import serializers

from perms.models.asset_access_request import AssetAccessRequest
from perms.utils.asset_elevation import PROTOCOL_ACTIONS, supported_actions


class AssetAccessRequestSubmitSerializer(serializers.Serializer):

    client_request_id = serializers.UUIDField()
    account_id = serializers.UUIDField()
    source_authorization_id = serializers.UUIDField()

    protocol = serializers.ChoiceField(
        choices=list(PROTOCOL_ACTIONS),
    )

    actions = serializers.IntegerField(
        min_value=1,
        max_value=2147483647,
    )

    duration_minutes = serializers.IntegerField(
        min_value=1,
        max_value=2147483647,
    )

    reason = serializers.CharField(
        max_length=1000,
        allow_blank=False,
        trim_whitespace=True,
    )

    def validate(self, attrs):
        if attrs['actions'] & ~supported_actions(attrs['protocol']):
            raise serializers.ValidationError(
                'Invalid protocol, actions or duration.'
            )

        return attrs


class AssetAccessRequestReadSerializer(
    serializers.ModelSerializer
):

    class Meta:
        model = AssetAccessRequest

        fields = [
            'id',
            'asset_id',
            'source_authorization_id',
            'granted_authorization_id',
            'revoked_at',
            'parent_request_id',
            'rerequest_allowed',
            'account_id',
            'protocol',
            'actions',
            'duration_minutes',
            'reason',
            'status',
            'decided_at',
            'decision_reason',
            'date_created',
            'date_updated',
        ]

        read_only_fields = fields
