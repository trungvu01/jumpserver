from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('perms', '0014_asset_elevation_grant')]
    operations = [
        migrations.AddField(
            model_name='assetaccessrequest', name='revoked_at',
            field=models.DateTimeField(null=True, blank=True, editable=False),
        ),
    ]
