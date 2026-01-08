from django.urls import path
from . import views, api

urlpatterns = [
    path('', views.index, name='index'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('generate-key/', views.generate_api_key, name='generate_api_key'),
    path('api/scan/', api.PhishScanAPI.as_view(), name='api_scan'),
]
