from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('perms', '0016_asset_elevation_connect_dependency')]
    operations = [
        migrations.AddField(model_name='assetaccessrequest', name='parent_request_id',
                            field=models.UUIDField(null=True, blank=True, unique=True, editable=False)),
        migrations.AddField(model_name='assetaccessrequest', name='rerequest_allowed',
                            field=models.BooleanField(default=False, editable=False)),
    ]
