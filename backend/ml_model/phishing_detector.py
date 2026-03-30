import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix
import re
import urllib.parse
from urllib.parse import urlparse
import tldextract
import joblib
import warnings
import os

warnings.filterwarnings('ignore')


class PhishingFeatureExtractor:
    """
    Advanced feature extraction for phishing URL detection
    Extracts 30+ features from URLs
    """
    
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'signin', 'verify', 'account', 'secure', 'update',
            'confirm', 'banking', 'password', 'credential', 'security',
            'authenticate', 'validation', 'billing', 'payment', 'wallet',
            'suspend', 'restricted', 'limited', 'access', 'confirm'
        ]
        
        self.shortening_services = [
            'bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly', 
            'buff.ly', 'is.gd', 'short.link', 'rebrand.ly', 'cutt.ly'
        ]
        
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq',
            '.xyz', '.top', '.club', '.online', '.site', '.work', '.live'
        ]
        
        self.brand_targets = [
            'paypal', 'apple', 'microsoft', 'amazon', 'google', 
            'facebook', 'netflix', 'bank', 'chase', 'wellsfargo',
            'citibank', 'amex', 'visa', 'mastercard', 'icloud'
        ]
    
    def extract_features(self, url):
        """Extract comprehensive features from URL"""
        features = {}
        
        try:
            # Parse URL components
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain
            
            # === URL Structure Features ===
            features['url_length'] = len(url)
            features['domain_length'] = len(domain)
            features['path_length'] = len(parsed.path)
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_question_marks'] = url.count('?')
            features['num_equals'] = url.count('=')
            features['num_ampersands'] = url.count('&')
            features['num_digits'] = sum(c.isdigit() for c in url)
            features['num_special_chars'] = len(re.findall(r'[^a-zA-Z0-9]', url))
            
            # === Domain Features ===
            features['has_ip_address'] = 1 if re.match(
                r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 
                extracted.domain
            ) else 0
            
            features['has_at_symbol'] = 1 if '@' in url else 0
            features['has_double_slash'] = 1 if url.count('//') > 1 else 0
            
            # Subdomain analysis
            subdomain_parts = extracted.subdomain.split('.') if extracted.subdomain else []
            features['subdomain_count'] = len(subdomain_parts)
            features['has_www'] = 1 if 'www' in extracted.subdomain else 0
            features['has_multiple_subdomains'] = 1 if len(subdomain_parts) > 1 else 0
            
            # === Suspicious Patterns ===
            features['has_suspicious_keyword'] = 1 if any(
                kw in url.lower() for kw in self.suspicious_keywords
            ) else 0
            
            features['suspicious_keyword_count'] = sum(
                1 for kw in self.suspicious_keywords if kw in url.lower()
            )
            
            features['is_shortened'] = 1 if any(
                svc in url.lower() for svc in self.shortening_services
            ) else 0
            
            features['has_suspicious_tld'] = 1 if any(
                url.lower().endswith(tld) for tld in self.suspicious_tlds
            ) else 0
            
            # === Security Features ===
            features['uses_https'] = 1 if parsed.scheme == 'https' else 0
            features['has_port'] = 1 if parsed.port else 0
            features['port_number'] = parsed.port if parsed.port else 0
            
            # Brand impersonation detection
            features['brand_in_domain'] = 1 if any(
                brand in extracted.domain.lower() for brand in self.brand_targets
            ) else 0
            
            features['brand_in_path'] = 1 if any(
                brand in parsed.path.lower() for brand in self.brand_targets
            ) else 0
            
            # Entropy calculation
            features['domain_entropy'] = self._calculate_entropy(extracted.domain)
            
            # Path analysis
            features['path_depth'] = parsed.path.count('/')
            features['has_query_params'] = 1 if parsed.query else 0
            features['query_length'] = len(parsed.query)
            features['num_query_params'] = len(urllib.parse.parse_qs(parsed.query))
            
            # Fragment analysis
            features['has_fragment'] = 1 if parsed.fragment else 0
            
            # Unicode/homograph attack detection
            features['has_unicode'] = 1 if any(ord(c) > 127 for c in url) else 0
            
            # Length ratios
            features['path_to_url_ratio'] = features['path_length'] / features['url_length'] if features['url_length'] > 0 else 0
            features['domain_to_url_ratio'] = features['domain_length'] / features['url_length'] if features['url_length'] > 0 else 0
            
            return features
            
        except Exception as e:
            # Return default features on error
            return self._get_default_features()
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text:
            return 0
        prob = [text.count(c) / len(text) for c in set(text)]
        return -sum(p * np.log2(p) for p in prob if p > 0)
    
    def _get_default_features(self):
        """Return default feature dictionary"""
        feature_names = self._get_feature_names()
        return {name: 0 for name in feature_names}
    
    def _get_feature_names(self):
        """Return list of all feature names"""
        return [
            'url_length', 'domain_length', 'path_length', 'num_dots',
            'num_hyphens', 'num_underscores', 'num_slashes',
            'num_question_marks', 'num_equals', 'num_ampersands',
            'num_digits', 'num_special_chars', 'has_ip_address',
            'has_at_symbol', 'has_double_slash', 'subdomain_count',
            'has_www', 'has_multiple_subdomains', 'has_suspicious_keyword',
            'suspicious_keyword_count', 'is_shortened', 'has_suspicious_tld',
            'uses_https', 'has_port', 'port_number', 'brand_in_domain',
            'brand_in_path', 'domain_entropy', 'path_depth',
            'has_query_params', 'query_length', 'num_query_params',
            'has_fragment', 'has_unicode', 'path_to_url_ratio',
            'domain_to_url_ratio'
        ]


class PhishingDetector:
    """
    Main phishing detection class with ensemble ML models
    """
    
    def __init__(self):
        self.feature_extractor = PhishingFeatureExtractor()
        self.rf_model = None
        self.gb_model = None
        self.is_trained = False
        
    def train(self, urls, labels, validation_split=0.2):
        """
        Train the phishing detection models
        
        Args:
            urls: List of URLs (strings)
            labels: List of labels (1 = phishing, 0 = legitimate)
            validation_split: Fraction of data for validation
        """
        print("🔍 Extracting features from URLs...")
        
        # Extract features
        features_list = []
        for i, url in enumerate(urls):
            if i % 100 == 0:
                print(f"   Processed {i}/{len(urls)} URLs...")
            features = self.feature_extractor.extract_features(url)
            features_list.append(features)
        
        X = pd.DataFrame(features_list)
        y = np.array(labels)
        
        print(f"✅ Extracted {X.shape[1]} features from {len(urls)} URLs")
        
        # Handle missing values
        X = X.fillna(0)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=validation_split, random_state=42, stratify=y
        )
        
        # Train Random Forest
        print("🌲 Training Random Forest...")
        self.rf_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'
        )
        self.rf_model.fit(X_train, y_train)
        
        # Train Gradient Boosting
        print("📈 Training Gradient Boosting...")
        self.gb_model = GradientBoostingClassifier(
            n_estimators=150,
            learning_rate=0.1,
            max_depth=5,
            random_state=42
        )
        self.gb_model.fit(X_train, y_train)
        
        # Evaluate
        rf_score = self.rf_model.score(X_test, y_test)
        gb_score = self.gb_model.score(X_test, y_test)
        
        # Ensemble prediction on test set
        rf_proba = self.rf_model.predict_proba(X_test)[:, 1]
        gb_proba = self.gb_model.predict_proba(X_test)[:, 1]
        ensemble_proba = (rf_proba + gb_proba) / 2
        ensemble_pred = (ensemble_proba > 0.5).astype(int)
        ensemble_score = np.mean(ensemble_pred == y_test)
        
        print(f"\n🎯 Model Performance:")
        print(f"   Random Forest Accuracy: {rf_score:.4f}")
        print(f"   Gradient Boosting Accuracy: {gb_score:.4f}")
        print(f"   Ensemble Accuracy: {ensemble_score:.4f}")
        
        # Cross-validation
        rf_cv = cross_val_score(self.rf_model, X, y, cv=5)
        print(f"   RF Cross-Val Accuracy: {rf_cv.mean():.4f} (+/- {rf_cv.std()*2:.4f})")
        
        # Classification report
        print(f"\n📊 Classification Report:")
        print(classification_report(y_test, ensemble_pred, target_names=['Legitimate', 'Phishing']))
        
        # Feature importance
        importance_df = pd.DataFrame({
            'feature': X.columns,
            'importance': self.rf_model.feature_importances_
        }).sort_values('importance', ascending=False)
        
        print(f"\n🔝 Top 10 Important Features:")
        for idx, row in importance_df.head(10).iterrows():
            print(f"   {row['feature']}: {row['importance']:.4f}")
        
        self.is_trained = True
        return self
    
    def predict(self, url):
        """
        Predict if URL is phishing
        
        Returns:
            dict: Prediction results with confidence scores
        """
        if not self.is_trained:
            raise ValueError("Model not trained! Call train() first.")
        
        # Extract features
        features = self.feature_extractor.extract_features(url)
        X = pd.DataFrame([features])
        X = X.fillna(0)
        
        # Get predictions from both models
        rf_proba = self.rf_model.predict_proba(X)[0]
        gb_proba = self.gb_model.predict_proba(X)[0]
        
        # Ensemble prediction (average probabilities)
        phishing_proba = (rf_proba[1] + gb_proba[1]) / 2
        legitimate_proba = (rf_proba[0] + gb_proba[0]) / 2
        
        is_phishing = phishing_proba > 0.5
        
        # Risk level
        if phishing_proba > 0.8:
            risk_level = "HIGH"
        elif phishing_proba > 0.5:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        # Detailed feature analysis for explanation
        feature_analysis = self._analyze_suspicious_features(features)
        
        return {
            'url': url,
            'is_phishing': bool(is_phishing),
            'confidence': float(phishing_proba),
            'risk_level': risk_level,
            'rf_confidence': float(rf_proba[1]),
            'gb_confidence': float(gb_proba[1]),
            'features': features,
            'suspicious_indicators': feature_analysis,
            'recommendation': 'BLOCK' if is_phishing else 'SAFE',
            'method': 'ml_ensemble'
        }
    
    def _analyze_suspicious_features(self, features):
        """Analyze which features triggered the suspicion"""
        indicators = []
        
        if features.get('has_ip_address', 0):
            indicators.append("❌ Uses IP address instead of domain name")
        
        if features.get('is_shortened', 0):
            indicators.append("⚠️ Uses URL shortening service")
        
        if features.get('has_suspicious_keyword', 0):
            count = features.get('suspicious_keyword_count', 0)
            indicators.append(f"⚠️ Contains suspicious keywords ({count} found)")
        
        if not features.get('uses_https', 1):
            indicators.append("⚠️ No HTTPS encryption")
        
        if features.get('domain_entropy', 0) > 3.5:
            indicators.append("❌ High entropy domain (likely auto-generated)")
        
        if features.get('subdomain_count', 0) > 2:
            indicators.append(f"⚠️ Multiple subdomains ({features['subdomain_count']})")
        
        if features.get('has_suspicious_tld', 0):
            indicators.append("⚠️ Suspicious top-level domain")
        
        if features.get('url_length', 0) > 75:
            indicators.append(f"⚠️ Very long URL ({features['url_length']} chars)")
        
        if features.get('has_at_symbol', 0):
            indicators.append("❌ Contains @ symbol (credential stealing pattern)")
        
        if features.get('has_unicode', 0):
            indicators.append("❌ Contains unicode characters (possible homograph attack)")
        
        if features.get('brand_in_domain', 0) and features.get('has_suspicious_keyword', 0):
            indicators.append("🚨 Brand name + suspicious keywords (likely impersonation)")
        
        return indicators
    
    def save_model(self, filepath):
        """Save trained model"""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            'rf_model': self.rf_model,
            'gb_model': self.gb_model,
            'feature_extractor': self.feature_extractor,
            'is_trained': True
        }, filepath)
        print(f"💾 Model saved to {filepath}")
    
    def load_model(self, filepath):
        """Load trained model"""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Model file not found: {filepath}")
        
        data = joblib.load(filepath)
        self.rf_model = data['rf_model']
        self.gb_model = data['gb_model']
        self.feature_extractor = data['feature_extractor']
        self.is_trained = data.get('is_trained', True)
        print(f"📂 Model loaded from {filepath}")
        return self
    
    def batch_predict(self, urls):
        """Predict multiple URLs at once"""
        results = []
        for url in urls:
            try:
                result = self.predict(url)
                results.append(result)
            except Exception as e:
                results.append({
                    'url': url,
                    'error': str(e),
                    'is_phishing': None
                })
        return results


# Example usage and training script
if __name__ == "__main__":
    print("🚀 PhishingGuard ML Model Trainer")
    print("=" * 50)
    
    # Sample training data (replace with real dataset)
    # In production, load from PhishTank, URLhaus, or Kaggle datasets
    sample_urls = [
        # Legitimate URLs (label = 0)
        "https://www.google.com/search?q=python",
        "https://github.com/user/repo",
        "https://www.amazon.com/product/12345",
        "https://stackoverflow.com/questions/12345",
        "https://www.microsoft.com/en-us/software",
        "https://www.apple.com/iphone",
        "https://www.linkedin.com/in/profile",
        "https://www.wikipedia.org/wiki/Python",
        "https://www.reddit.com/r/programming",
        "https://www.nytimes.com/2024/article",
        
        # Phishing URLs (label = 1)
        "http://192.168.1.1/login.php?user=admin",
        "https://paypa1-secure.verify-account.com/login",
        "http://bit.ly/3x4mple-bank-login",
        "https://www.google.com.phishing-site.com/login",
        "http://secure-banking-update.tk/verify",
        "http://login-appleid.verify.secure-confirm.com",
        "https://amaz0n-security.verify.com/signin",
        "http://netflix-account.suspend.tk/login",
        "https://microsoft-verify.secure-update.xyz/login",
        "http://bankofamerica.login.verify.tk/secure",
    ]
    
    labels = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    
    # Initialize and train
    detector = PhishingDetector()
    detector.train(sample_urls, labels)
    
    # Save model
    detector.save_model('../../models/phishing_model.pkl')
    
    # Test predictions
    test_urls = [
        "https://www.linkedin.com/login",
        "http://192.168.0.1/paypal/login.html",
        "https://github.com",
        "https://amaz0n-security.verify.com",
        "https://www.chase.com",
        "http://chase.verify-account.tk/login"
    ]
    
    print("\n" + "=" * 60)
    print("🔍 TESTING PREDICTIONS")
    print("=" * 60)
    
    for url in test_urls:
        result = detector.predict(url)
        status_icon = "🚨" if result['is_phishing'] else "✅"
        print(f"\n{status_icon} URL: {url}")
        print(f"   Result: {'PHISHING' if result['is_phishing'] else 'LEGITIMATE'}")
        print(f"   Confidence: {result['confidence']:.2%}")
        print(f"   Risk Level: {result['risk_level']}")
        if result['suspicious_indicators']:
            print(f"   Indicators:")
            for ind in result['suspicious_indicators']:
                print(f"      • {ind}")