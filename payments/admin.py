from django.contrib import admin

from .models import Payment, Subscription


@admin.register(Subscription)
class SubscriptionAdmin(admin.ModelAdmin):
    """Administração de assinaturas dos usuários."""

    list_display = [
        'id',
        'user',
        'status',
        'plan_type',
        'is_active_display',
        'expires_at',
        'mp_preapproval_id',
        'updated_at',
    ]
    list_filter = ['status', 'plan_type']
    search_fields = [
        'user__username',
        'user__email',
        'user__first_name',
        'mp_preapproval_id',
    ]
    readonly_fields = ['created_at', 'updated_at']

    @admin.display(boolean=True, description='Acesso Ativo')
    def is_active_display(self, obj: Subscription) -> bool:
        return obj.is_active


@admin.register(Payment)
class PaymentAdmin(admin.ModelAdmin):
    """Administração de pagamentos vinculados às assinaturas."""

    list_display = [
        'id',
        'mp_payment_id',
        'subscription',
        'amount',
        'payment_method',
        'status',
        'external_reference',
        'created_at',
    ]
    list_filter = ['status', 'payment_method']
    search_fields = [
        'mp_payment_id',
        'external_reference',
        'subscription__user__username',
        'subscription__user__email',
        'subscription__mp_preapproval_id',
    ]
    readonly_fields = ['created_at', 'updated_at']
