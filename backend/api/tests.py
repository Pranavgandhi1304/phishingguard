from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APITestCase
from rest_framework import status
from django.contrib.auth.models import User

class URLScannerTests(APITestCase):
    def test_scan_safe_url(self):
        url = reverse('scanner-scan')
        data = {'url': 'https://www.google.com'}
        response = self.client.post(url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn('is_phishing', response.data)
    
    def test_scan_invalid_url(self):
        url = reverse('scanner-scan')
        data = {'url': 'not-a-valid-url'}
        response = self.client.post(url, data, format='json')
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

class BlockchainReportTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='testpass')
        self.client.force_authenticate(user=self.user)
    
    def test_report_requires_auth(self):
        self.client.logout()
        url = reverse('report-report-phishing')
        response = self.client.post(url, {}, format='json')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)