from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import URLScannerViewSet, BlockchainReportViewSet, ValidatorNodeViewSet

router = DefaultRouter()
router.register(r'scan', URLScannerViewSet, basename='scanner')
router.register(r'report', BlockchainReportViewSet, basename='report')
router.register(r'validators', ValidatorNodeViewSet, basename='validator')

urlpatterns = [
    path('', include(router.urls)),
]