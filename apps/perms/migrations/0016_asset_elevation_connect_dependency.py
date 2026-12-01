from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('perms', '0015_asset_elevation_revoked_at')]
    operations = [
        migrations.AddField(
            model_name='assetaccessrequest', name='connect_grant_id',
            field=models.UUIDField(null=True, blank=True, editable=False),
        ),
    ]
