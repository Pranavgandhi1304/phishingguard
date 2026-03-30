from rest_framework import serializers
from .models import ScanLog, Report, ValidatorNode


class URLScanRequestSerializer(serializers.Serializer):
    url = serializers.URLField(required=True, help_text="URL to scan for phishing")


class ScanLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanLog
        fields = '__all__'


class ReportSerializer(serializers.ModelSerializer):
    reporter_username = serializers.CharField(source='reporter.username', read_only=True)
    
    class Meta:
        model = Report
        fields = ['id', 'url', 'reporter', 'reporter_username', 'severity', 'category', 
                  'evidence', 'tx_hash', 'ml_confidence', 'status', 'created_at']


class BlockchainReportSerializer(serializers.Serializer):
    url = serializers.URLField(required=True)
    severity = serializers.IntegerField(min_value=1, max_value=10, required=True)
    category = serializers.CharField(max_length=50, required=False, default='phishing')
    evidence = serializers.CharField(required=False, allow_blank=True)


class ValidatorNodeSerializer(serializers.ModelSerializer):
    class Meta:
        model = ValidatorNode
        fields = '__all__'