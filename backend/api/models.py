from django.db import models
from django.contrib.auth.models import User

class ScanLog(models.Model):
    url = models.URLField()
    result = models.BooleanField()  # True = phishing
    confidence = models.FloatField()
    risk_level = models.CharField(max_length=10)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-timestamp']
        db_table = 'scan_logs'

    def __str__(self):
        return f"{self.url} - {'Phishing' if self.result else 'Safe'}"


class Report(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('verified', 'Verified'),
        ('rejected', 'Rejected'),
    ]
    
    url = models.URLField()
    reporter = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reports')
    severity = models.IntegerField(choices=[(i, i) for i in range(1, 11)])
    category = models.CharField(max_length=50, default='phishing')
    evidence = models.TextField(blank=True)
    tx_hash = models.CharField(max_length=66, blank=True)
    ml_confidence = models.FloatField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-created_at']
        db_table = 'reports'

    def __str__(self):
        return f"{self.url} (Severity: {self.severity})"


class ValidatorNode(models.Model):
    address = models.CharField(max_length=42, unique=True)  # ETH address
    name = models.CharField(max_length=100)
    is_active = models.BooleanField(default=True)
    reputation_score = models.IntegerField(default=100)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'validator_nodes'

    def __str__(self):
        return self.name or self.address