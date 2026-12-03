from django.db import migrations


def backfill_subscription_organizations(apps, schema_editor):
    Subscription = apps.get_model('payments', 'Subscription')
    UserProfile = apps.get_model('core', 'UserProfile')
    Organization = apps.get_model('core', 'Organization')

    default_org = Organization.objects.filter(name='Imobiliária Padrão').order_by('id').first()

    for sub in Subscription.objects.all().iterator():
        changed = []

        org = None
        if sub.organization_id:
            org = Organization.objects.filter(pk=sub.organization_id).first()

        if org is None and sub.user_id:
            profile = (
                UserProfile.objects.filter(user_id=sub.user_id, organization_id__isnull=False)
                .select_related('organization')
                .first()
            )
            if profile is not None:
                org = profile.organization
            else:
                org = Organization.objects.filter(owner_id=sub.user_id).order_by('id').first()

        if org is None and default_org is not None:
            org = default_org

        if org is None and Subscription.objects.exists():
            org = Organization.objects.create(
                name='Imobiliária Padrão',
                account_type='agency',
                max_active_users=30,
                is_active=True,
            )
            default_org = org

        if org is not None and sub.organization_id != org.id:
            sub.organization_id = org.id
            changed.append('organization')

        if sub.current_period_end is None and sub.expires_at is not None:
            sub.current_period_end = sub.expires_at
            changed.append('current_period_end')

        if not sub.plan_code:
            org_type = org.account_type if org is not None else 'individual'
            sub.plan_code = 'agency_monthly' if org_type == 'agency' else 'individual_monthly'
            changed.append('plan_code')

        if not sub.billing_cycle:
            sub.billing_cycle = 'annual' if str(sub.plan_code).endswith('_annual') else 'monthly'
            changed.append('billing_cycle')

        if changed:
            sub.save(update_fields=changed)


class Migration(migrations.Migration):

    dependencies = [
        ('payments', '0002_subscription_auto_renew_subscription_billing_cycle_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_subscription_organizations, migrations.RunPython.noop),
    ]
