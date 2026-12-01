from django.db import migrations


def remove_obsolete_permissions(apps, schema_editor):
    # Keep the content type for historical audit references; retire only the
    # permissions belonging to the removed, custom Visibility model.
    Permission = apps.get_model('auth', 'Permission')
    Permission.objects.using(schema_editor.connection.alias).filter(
        content_type__app_label='perms',
        content_type__model='assetvisibilitypolicy',
    ).delete()


class Migration(migrations.Migration):
    dependencies = [('perms', '0017_asset_request_retry')]
    operations = [
        migrations.RunPython(remove_obsolete_permissions),
        migrations.DeleteModel(name='AssetVisibilityPolicy'),
    ]
