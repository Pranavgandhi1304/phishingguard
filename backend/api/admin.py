from django.contrib import admin
from .models import ScanLog, Report, ValidatorNode

@admin.register(ScanLog)
class ScanLogAdmin(admin.ModelAdmin):
    list_display = ['url', 'result', 'confidence', 'risk_level', 'timestamp']
    list_filter = ['result', 'risk_level', 'timestamp']
    search_fields = ['url']
    readonly_fields = ['timestamp']

@admin.register(Report)
class ReportAdmin(admin.ModelAdmin):
    list_display = ['url', 'reporter', 'severity', 'status', 'created_at']
    list_filter = ['status', 'severity', 'created_at']
    search_fields = ['url', 'reporter__username']

@admin.register(ValidatorNode)
class ValidatorNodeAdmin(admin.ModelAdmin):
    list_display = ['address', 'name', 'is_active', 'reputation_score']
    list_filter = ['is_active']