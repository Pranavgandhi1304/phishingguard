from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny, IsAuthenticatedOrReadOnly
from django.core.cache import cache
from django.conf import settings
from django.db.models import Count, Avg
import hashlib
import json
from web3 import Web3
import requests
from datetime import datetime, timedelta
import ipaddress
import socket
import ssl
import whois
from urllib.parse import urlparse
import re

from .models import ScanLog, Report, ValidatorNode
from .serializers import (
    ScanLogSerializer, 
    ReportSerializer, 
    URLScanRequestSerializer,
    BlockchainReportSerializer,
    ValidatorNodeSerializer
)

# Import ML model
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '../ml_model'))
try:
    from phishing_detector import PhishingDetector
except ImportError:
    # Fallback if ML model not trained yet
    PhishingDetector = None


class URLScannerViewSet(viewsets.ViewSet):
    """
    API endpoints for URL scanning and phishing detection
    """
    permission_classes = [AllowAny]
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.detector = None
        if PhishingDetector:
            self.detector = PhishingDetector()
            try:
                model_path = os.path.join(settings.BASE_DIR, 'models', 'phishing_model.pkl')
                if os.path.exists(model_path):
                    self.detector.load_model(model_path)
            except:
                pass
    
    @action(detail=False, methods=['post'])
    def scan(self, request):
        """
        POST /api/v1/scan/scan/
        Scan a URL for phishing indicators
        """
        serializer = URLScanRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        
        url = serializer.validated_data['url']
        
        # Validate URL format
        if not self._is_valid_url(url):
            return Response({'error': 'Invalid URL format'}, status=status.HTTP_400_BAD_REQUEST)
        
        # Check cache first (cache for 1 hour)
        cache_key = f"scan_{hashlib.md5(url.encode()).hexdigest()}"
        cached_result = cache.get(cache_key)
        if cached_result:
            return Response(cached_result)
        
        # Perform comprehensive scan
        try:
            scan_result = self._comprehensive_scan(url)
        except Exception as e:
            return Response({'error': f'Scan failed: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        
        # Cache result for 1 hour
        cache.set(cache_key, scan_result, 3600)
        
        # Log scan (async in production)
        try:
            ScanLog.objects.create(
                url=url,
                result=scan_result['is_phishing'],
                confidence=scan_result['confidence'],
                risk_level=scan_result['risk_level'],
                ip_address=self._get_client_ip(request)
            )
        except:
            pass
        
        return Response(scan_result)
    
    @action(detail=False, methods=['get'])
    def stats(self, request):
        """
        GET /api/v1/scan/stats/
        Get scanning statistics
        """
        total_scans = ScanLog.objects.count()
        threats_blocked = ScanLog.objects.filter(result=True).count()
        avg_confidence = ScanLog.objects.filter(result=True).aggregate(Avg('confidence'))['confidence__avg'] or 0
        
        # Calculate average response time (mock for now)
        avg_response_time = 150  # milliseconds
        
        return Response({
            'total_scans': total_scans,
            'threats_blocked': threats_blocked,
            'blockchain_reports': Report.objects.filter(status='verified').count(),
            'avg_response_time': avg_response_time,
            'avg_confidence': round(avg_confidence * 100, 2) if avg_confidence else 0
        })
    
    def _is_valid_url(self, url):
        """Basic URL validation"""
        regex = re.compile(
            r'^(?:http|ftp)s?://'
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|'
            r'localhost|'
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
            r'(?::\d+)?'
            r'(?:/?|[/?]\S+)$', re.IGNORECASE)
        return re.match(regex, url) is not None
    
    def _get_client_ip(self, request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
    
    def _comprehensive_scan(self, url):
        """Perform multi-layered security scan"""
        result = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'scan_id': hashlib.sha256(f"{url}{datetime.now()}".encode()).hexdigest()[:16]
        }
        
        # Layer 1: ML Model Detection
        ml_result = self._ml_detection(url)
        result['ml_analysis'] = ml_result
        
        # Layer 2: Blockchain Blacklist Check
        blockchain_result = self._check_blockchain(url)
        result['blockchain_check'] = blockchain_result
        
        # Layer 3: Real-time Analysis
        realtime_result = self._realtime_analysis(url)
        result['realtime_analysis'] = realtime_result
        
        # Layer 4: Domain Intelligence
        domain_intel = self._domain_intelligence(url)
        result['domain_intelligence'] = domain_intel
        
        # Final verdict calculation
        threat_score = 0.0
        
        # ML contribution (max 0.5)
        if ml_result.get('is_phishing'):
            threat_score += 0.5 * ml_result.get('confidence', 0)
        
        # Blockchain contribution (max 0.3)
        if blockchain_result.get('is_blacklisted'):
            threat_score += 0.3
        
        # Real-time contribution (max 0.2)
        realtime_score = realtime_result.get('suspicious_score', 0)
        threat_score += 0.2 * realtime_score
        
        result['is_phishing'] = threat_score > 0.5
        result['confidence'] = min(threat_score, 1.0)
        
        # Risk level
        if result['confidence'] > 0.8:
            result['risk_level'] = 'HIGH'
        elif result['confidence'] > 0.5:
            result['risk_level'] = 'MEDIUM'
        else:
            result['risk_level'] = 'LOW'
        
        result['recommendation'] = 'BLOCK' if result['is_phishing'] else 'ALLOW'
        
        return result
    
    def _ml_detection(self, url):
        """ML-based phishing detection"""
        if self.detector and self.detector.is_trained:
            try:
                return self.detector.predict(url)
            except Exception as e:
                return {
                    'is_phishing': False,
                    'confidence': 0.0,
                    'risk_level': 'UNKNOWN',
                    'error': str(e),
                    'indicators': []
                }
        else:
            # Fallback: basic heuristic detection
            return self._heuristic_detection(url)
    
    def _heuristic_detection(self, url):
        """Basic heuristic detection when ML model not available"""
        indicators = []
        score = 0.0
        
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        # Check for IP address
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            indicators.append("Uses IP address instead of domain")
            score += 0.3
        
        # Check for suspicious keywords
        suspicious_keywords = ['login', 'signin', 'verify', 'account', 'secure', 'update',
                              'confirm', 'banking', 'password', 'credential']
        found_keywords = [kw for kw in suspicious_keywords if kw in url.lower()]
        if found_keywords:
            indicators.append(f"Contains suspicious keywords: {', '.join(found_keywords)}")
            score += 0.2
        
        # Check for HTTP (no HTTPS)
        if parsed.scheme == 'http':
            indicators.append("No HTTPS encryption")
            score += 0.1
        
        # Very long URL
        if len(url) > 100:
            indicators.append(f"Very long URL ({len(url)} characters)")
            score += 0.1
        
        # Multiple subdomains
        subdomain_count = domain.count('.')
        if subdomain_count > 3:
            indicators.append(f"Multiple subdomains ({subdomain_count})")
            score += 0.1
        
        return {
            'is_phishing': score > 0.5,
            'confidence': min(score, 1.0),
            'risk_level': 'HIGH' if score > 0.8 else 'MEDIUM' if score > 0.5 else 'LOW',
            'indicators': indicators,
            'method': 'heuristic'
        }
    
    def _check_blockchain(self, url):
        """Check URL against blockchain blacklist"""
        if not settings.CONTRACT_ADDRESS or not settings.BLOCKCHAIN_RPC:
            return {
                'is_blacklisted': False,
                'verified_on_blockchain': False,
                'error': 'Blockchain not configured'
            }
        
        try:
            w3 = Web3(Web3.HTTPProvider(settings.BLOCKCHAIN_RPC))
            
            if not w3.is_connected():
                return {
                    'is_blacklisted': False,
                    'verified_on_blockchain': False,
                    'error': 'Cannot connect to blockchain'
                }
            
            contract = w3.eth.contract(
                address=settings.CONTRACT_ADDRESS,
                abi=settings.CONTRACT_ABI
            )
            
            is_blacklisted, severity = contract.functions.isBlacklisted(url).call()
            
            return {
                'is_blacklisted': is_blacklisted,
                'severity': severity,
                'verified_on_blockchain': True,
                'contract_address': settings.CONTRACT_ADDRESS
            }
            
        except Exception as e:
            return {
                'is_blacklisted': False,
                'error': str(e),
                'verified_on_blockchain': False
            }
    
    def _realtime_analysis(self, url):
        """Perform real-time security checks"""
        analysis = {
            'suspicious_score': 0.0,
            'checks': {}
        }
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            
            if not domain:
                return analysis
            
            # DNS resolution check
            try:
                ip = socket.gethostbyname(domain)
                analysis['checks']['dns_resolves'] = True
                analysis['checks']['ip_address'] = ip
                
                # Check if IP is private
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if ip_obj.is_private:
                        analysis['checks']['is_private_ip'] = True
                        analysis['suspicious_score'] += 0.3
                    else:
                        analysis['checks']['is_private_ip'] = False
                except:
                    pass
            except:
                analysis['checks']['dns_resolves'] = False
                analysis['suspicious_score'] += 0.2
            
            # SSL Certificate check (only for HTTPS)
            if parsed.scheme == 'https':
                try:
                    context = ssl.create_default_context()
                    with socket.create_connection((domain, 443), timeout=3) as sock:
                        with context.wrap_socket(sock, server_hostname=domain) as ssock:
                            cert = ssock.getpeercert()
                            analysis['checks']['ssl_valid'] = True
                            analysis['checks']['ssl_issuer'] = str(cert.get('issuer'))
                            
                            # Check expiry
                            not_after = cert.get('notAfter')
                            if not_after:
                                analysis['checks']['ssl_expiry'] = not_after
                except Exception as e:
                    analysis['checks']['ssl_valid'] = False
                    analysis['checks']['ssl_error'] = str(e)
                    analysis['suspicious_score'] += 0.1
            else:
                analysis['checks']['ssl_valid'] = False
                analysis['suspicious_score'] += 0.2
            
            # WHOIS lookup (with timeout)
            try:
                w = whois.whois(domain)
                creation_date = w.creation_date
                
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                if creation_date:
                    if isinstance(creation_date, datetime):
                        age_days = (datetime.now() - creation_date).days
                        analysis['checks']['domain_age_days'] = age_days
                        
                        # New domains are suspicious
                        if age_days < 30:
                            analysis['suspicious_score'] += 0.3
                        elif age_days < 90:
                            analysis['suspicious_score'] += 0.1
            except:
                analysis['checks']['whois_error'] = True
            
        except Exception as e:
            analysis['checks']['error'] = str(e)
        
        return analysis
    
    def _domain_intelligence(self, url):
        """Gather domain intelligence from external sources"""
        intel = {
            'reputation_sources': {}
        }
        
        # Check Google Safe Browsing
        if settings.GOOGLE_SAFE_BROWSING_API_KEY:
            try:
                gs_result = self._check_google_safe_browsing(url)
                intel['reputation_sources']['google_safe_browsing'] = gs_result
            except Exception as e:
                intel['reputation_sources']['google_safe_browsing'] = {'error': str(e)}
        
        # Check VirusTotal
        if settings.VIRUSTOTAL_API_KEY:
            try:
                vt_result = self._check_virustotal(url)
                intel['reputation_sources']['virustotal'] = vt_result
            except Exception as e:
                intel['reputation_sources']['virustotal'] = {'error': str(e)}
        
        return intel
    
    def _check_google_safe_browsing(self, url):
        """Check URL against Google Safe Browsing API"""
        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={settings.GOOGLE_SAFE_BROWSING_API_KEY}"
        
        payload = {
            "client": {
                "clientId": "phishingguard",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        
        response = requests.post(api_url, json=payload, timeout=5)
        data = response.json()
        
        return {
            'matches': data.get('matches', []),
            'is_threat': len(data.get('matches', [])) > 0
        }
    
    def _check_virustotal(self, url):
        """Check URL against VirusTotal API"""
        headers = {
            "x-apikey": settings.VIRUSTOTAL_API_KEY
        }
        
        # URL ID is SHA256 of URL
        url_id = hashlib.sha256(url.encode()).hexdigest()
        vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        
        response = requests.get(vt_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            attributes = data.get('data', {}).get('attributes', {})
            
            return {
                'last_analysis_stats': attributes.get('last_analysis_stats', {}),
                'reputation': attributes.get('reputation', 0),
                'total_votes': attributes.get('total_votes', {})
            }
        else:
            return {'error': 'URL not found in VirusTotal database', 'status_code': response.status_code}


class BlockchainReportViewSet(viewsets.ViewSet):
    """
    API endpoints for blockchain-based reporting
    """
    permission_classes = [IsAuthenticated]
    
    @action(detail=False, methods=['post'])
    def report_phishing(self, request):
        """
        POST /api/v1/report/report_phishing/
        Report phishing URL to blockchain
        """
        serializer = BlockchainReportSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        
        url = serializer.validated_data['url']
        severity = serializer.validated_data['severity']
        category = serializer.validated_data.get('category', 'phishing')
        evidence = serializer.validated_data.get('evidence', '')
        
        # Get ML confidence
        scanner = URLScannerViewSet()
        ml_result = scanner._ml_detection(url)
        ml_confidence = ml_result.get('confidence', 0)
        
        # Verify with ML model first (must have some suspicion)
        if not ml_result.get('is_phishing') and ml_confidence < 0.3:
            return Response({
                'error': 'ML model does not detect sufficient phishing indicators',
                'ml_confidence': ml_confidence,
                'suggestion': 'URL appears safe. If you disagree, provide additional evidence.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Submit to blockchain
        try:
            tx_hash = self._submit_to_blockchain(
                url=url,
                domain=urlparse(url).netloc,
                severity=severity,
                category=category,
                evidence=evidence,
                reporter=request.user
            )
            
            # Save to local DB
            report = Report.objects.create(
                url=url,
                reporter=request.user,
                severity=severity,
                category=category,
                evidence=evidence,
                tx_hash=tx_hash,
                ml_confidence=ml_confidence,
                status='pending'
            )
            
            return Response({
                'success': True,
                'tx_hash': tx_hash,
                'report_id': report.id,
                'ml_confidence': ml_confidence,
                'message': 'Report submitted to blockchain for verification'
            })
            
        except Exception as e:
            return Response({
                'error': str(e),
                'message': 'Blockchain submission failed'
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    @action(detail=False, methods=['get'])
    def my_reports(self, request):
        """
        GET /api/v1/report/my_reports/
        Get current user's reports
        """
        reports = Report.objects.filter(reporter=request.user)
        serializer = ReportSerializer(reports, many=True)
        return Response(serializer.data)
    
    @action(detail=False, methods=['get'])
    def blacklist(self, request):
        """
        GET /api/v1/report/blacklist/
        Get current blockchain blacklist
        """
        try:
            if not settings.CONTRACT_ADDRESS:
                return Response({'error': 'Blockchain not configured'}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
            
            w3 = Web3(Web3.HTTPProvider(settings.BLOCKCHAIN_RPC))
            contract = w3.eth.contract(
                address=settings.CONTRACT_ADDRESS,
                abi=settings.CONTRACT_ABI
            )
            
            # Get paginated results
            start = int(request.query_params.get('start', 0))
            limit = min(int(request.query_params.get('limit', 100)), 100)  # Max 100
            
            hashes = contract.functions.getAllActiveHashes(start, limit).call()
            
            reports = []
            for h in hashes:
                try:
                    report = contract.functions.getReport(h).call()
                    reports.append({
                        'hash': h.hex(),
                        'url': report[0],
                        'domain': report[1],
                        'timestamp': report[3],
                        'severity': report[5],
                        'category': report[6],
                        'verifications': report[7],
                        'is_active': report[8]
                    })
                except:
                    continue
            
            return Response({
                'count': len(reports),
                'reports': reports,
                'contract_address': settings.CONTRACT_ADDRESS,
                'start': start,
                'limit': limit
            })
            
        except Exception as e:
            return Response({
                'error': str(e)
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    def _submit_to_blockchain(self, url, domain, severity, category, evidence, reporter):
        """Submit report to Ethereum smart contract"""
        if not settings.WALLET_PRIVATE_KEY:
            raise ValueError("Wallet private key not configured")
        
        w3 = Web3(Web3.HTTPProvider(settings.BLOCKCHAIN_RPC))
        
        # Ensure connection
        if not w3.is_connected():
            raise ConnectionError("Cannot connect to blockchain")
        
        contract = w3.eth.contract(
            address=settings.CONTRACT_ADDRESS,
            abi=settings.CONTRACT_ABI
        )
        
        # Build transaction
        try:
            tx = contract.functions.reportPhishingURL(
                url,
                domain,
                severity,
                category,
                evidence
            ).build_transaction({
                'from': settings.WALLET_ADDRESS,
                'nonce': w3.eth.get_transaction_count(settings.WALLET_ADDRESS),
                'gas': 300000,
                'gasPrice': w3.to_wei('20', 'gwei')
            })
        except Exception as e:
            raise ValueError(f"Failed to build transaction: {str(e)}")
        
        # Sign and send
        try:
            signed_tx = w3.eth.account.sign_transaction(tx, settings.WALLET_PRIVATE_KEY)
            tx_hash = w3.eth.send_raw_transaction(signed_tx.rawTransaction)
            return tx_hash.hex()
        except Exception as e:
            raise ValueError(f"Failed to send transaction: {str(e)}")


class ValidatorNodeViewSet(viewsets.ModelViewSet):
    """
    API for managing validator nodes
    """
    queryset = ValidatorNode.objects.all()
    serializer_class = ValidatorNodeSerializer
    permission_classes = [IsAuthenticatedOrReadOnly]