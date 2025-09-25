from django.urls import path
from . import views

urlpatterns = [
    path('callback/', views.webhook_callback, name='webhook_callback'),
    path("callback/encrypted/", views.encrypted_webhook_callback, name="webhook_encrypted")
]

