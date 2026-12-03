from django.urls import path

from payments import views

app_name = 'payments'

urlpatterns = [
    path('checkout/', views.checkout_view, name='checkout'),
    path('assinatura/', views.subscription_detail_view, name='subscription_detail'),
    path('assinatura-pendente/', views.subscription_pending_view, name='subscription_pending'),
    path('api/create-subscription/', views.create_subscription_view, name='create_subscription'),
    path('api/subscription-status/', views.subscription_status_view, name='subscription_status'),
    path('api/cancel-subscription/', views.cancel_subscription_view, name='cancel_subscription'),
    path('webhooks/mercadopago/', views.mercadopago_webhook_view, name='mercadopago_webhook'),
]
