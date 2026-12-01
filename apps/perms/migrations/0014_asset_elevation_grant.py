from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('perms', '0013_asset_elevation_identity')]
    operations = [
        migrations.AddField(
            model_name='assetpermission', name='elevation_request_id',
            field=models.UUIDField(null=True, blank=True, editable=False, unique=True,
                                   verbose_name='Elevation request ID'),
        ),
        migrations.AddIndex(
            model_name='assetaccessrequest',
            index=models.Index(fields=['org_id', 'approver_user_id', 'status'],
                               name='pam_req_reviewer_status_idx'),
        ),
        migrations.AddIndex(
            model_name='assetaccessrequest',
            index=models.Index(fields=['requester_id', 'asset_id', 'status'],
                               name='pam_req_asset_grant_idx'),
        ),
    ]
