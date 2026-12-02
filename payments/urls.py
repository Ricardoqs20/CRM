from django.urls import path

from payments import views

app_name = 'payments'

urlpatterns = [
    path('checkout/', views.checkout_view, name='checkout'),
    path('api/process-payment/', views.process_payment_view, name='process_payment'),
    path('api/create-subscription/', views.create_subscription_view, name='create_subscription'),
    path('webhooks/mercadopago/', views.mercadopago_webhook_view, name='mercadopago_webhook'),
]
