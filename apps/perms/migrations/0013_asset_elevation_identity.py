from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('perms', '0012_asset_visibility_approvers')]
    operations = [
        migrations.AddField(
            model_name='assetpermission', name='creator_user_id',
            field=models.UUIDField(null=True, blank=True, editable=False, db_index=True,
                                   verbose_name='Creator user ID'),
        ),
        migrations.AddField(
            model_name='assetaccessrequest', name='source_authorization_id',
            field=models.UUIDField(null=True, blank=True, db_index=True),
        ),
        migrations.AddField(
            model_name='assetaccessrequest', name='approver_user_id',
            field=models.UUIDField(null=True, blank=True, db_index=True),
        ),
        migrations.AddField(
            model_name='assetaccessrequest', name='granted_authorization_id',
            field=models.UUIDField(null=True, blank=True, unique=True),
        ),
    ]
