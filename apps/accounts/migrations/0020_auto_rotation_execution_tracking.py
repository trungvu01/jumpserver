from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0019_account_auto_rotation_schedule"),
    ]

    operations = [
        migrations.AddField(
            model_name="accountautorotationschedule",
            name="execution_id",
            field=models.UUIDField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="accountautorotationschedule",
            name="dispatch_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
