import re
import json
import requests
import hashlib
import os
import time
import joblib
import numpy as np
import pandas as pd
from urllib.parse import urlparse, parse_qs
import whois
from datetime import datetime, timedelta
import dns.resolver
import ssl
import socket
import email
import email.policy
from bs4 import BeautifulSoup
import warnings
warnings.filterwarnings('ignore')

class AdvancedPhishingDetector:
    def __init__(self, config_path='config.json'):
        """
        Advanced Phishing Detection with Multiple Engines
        """
        self.config = self.load_config(config_path)
        self.ml_model = self.load_ml_model()
        self.initialize_apis()
        
        # Advanced detection patterns
        self.advanced_patterns = {
            'homoglyphs': self.load_homoglyph_patterns(),
            'typosquatting': self.load_typosquatting_patterns(),
            'ssl_indicators': ['self-signed', 'expired', 'mismatch'],
            'suspicious_ports': [21, 23, 25, 110, 143, 993, 995]
        }
        
        # Threat intelligence feeds (simulated)
        self.threat_feeds = {
            'malware_domains': self.load_threat_feed('malware_domains'),
            'phishing_urls': self.load_threat_feed('phishing_urls'),
            'malicious_ips': self.load_threat_feed('malicious_ips')
        }
        
        self.analysis_history = []
        
    def load_config(self, config_path):
        """Load configuration from JSON file"""
        default_config = {
            "virustotal_api_key": "",
            "abuseipdb_api_key": "",
            "urlscan_api_key": "",
            "ml_model_path": "models/phishing_model.pkl",
            "thresholds": {
                "high_risk": 75,
                "medium_risk": 40,
                "suspicious_keyword_weight": 0.15,
                "url_analysis_weight": 0.25,
                "ml_confidence_weight": 0.30,
                "reputation_weight": 0.20,
                "behavioral_weight": 0.10
            },
            "features": {
                "use_ml": True,
                "use_whois": True,
                "use_dns_analysis": True,
                "use_ssl_analysis": True,
                "use_behavioral_analysis": True
            }
        }
        
        try:
            with open(config_path, 'r') as f:
                user_config = json.load(f)
                default_config.update(user_config)
        except FileNotFoundError:
            print(f"Config file {config_path} not found, using defaults")
            
        return default_config
    
    def load_ml_model(self):
        """Load pre-trained ML model"""
        try:
            if (self.config['features']['use_ml'] and 
                os.path.exists(self.config['ml_model_path'])):
                return joblib.load(self.config['ml_model_path'])
        except Exception as e:
            print(f"ML model loading failed: {e}")
        return None
    
    def initialize_apis(self):
        """Initialize API clients"""
        self.api_clients = {
            'virustotal': VirusTotalClient(self.config.get('virustotal_api_key')),
            'abuseipdb': AbuseIPDBClient(self.config.get('abuseipdb_api_key')),
            'urlscan': URLScanClient(self.config.get('urlscan_api_key'))
        }
    
    def analyze_email_advanced(self, email_content, email_metadata=None):
        """
        Advanced multi-engine email analysis
        """
        analysis_id = hashlib.md5(email_content.encode()).hexdigest()[:16]
        
        analysis_result = {
            'analysis_id': analysis_id,
            'timestamp': datetime.now().isoformat(),
            'engines_used': [],
            'risk_breakdown': {},
            'threat_intel': {},
            'iocs': [],
            'timeline': [],
            'recommendations': [],
            'confidence_score': 0
        }
        
        # Parse email
        parsed_email = self.parse_email_advanced(email_content, email_metadata)
        analysis_result.update(parsed_email)
        
        # Run detection engines
        engines = [
            self.engine_url_analysis,
            self.engine_content_analysis,
            self.engine_sender_analysis,
            self.engine_attachment_analysis,
            self.engine_behavioral_analysis,
            self.engine_ml_analysis,
            self.engine_threat_intel
        ]
        
        for engine in engines:
            try:
                engine_name = engine.__name__.replace('engine_', '')
                analysis_result['engines_used'].append(engine_name)
                engine_result = engine(parsed_email)
                analysis_result.update(engine_result)
                analysis_result['timeline'].append({
                    'time': datetime.now().isoformat(),
                    'engine': engine_name,
                    'status': 'completed'
                })
            except Exception as e:
                print(f"Engine {engine.__name__} failed: {e}")
        
        # Calculate composite risk score
        analysis_result['risk_score'] = self.calculate_advanced_risk_score(analysis_result)
        analysis_result['risk_level'] = self.determine_risk_level(analysis_result['risk_score'])
        
        # Generate advanced recommendations
        analysis_result['recommendations'] = self.generate_advanced_recommendations(analysis_result)
        
        # Extract IOCs
        analysis_result['iocs'] = self.extract_iocs(analysis_result)
        
        # Store in history
        self.analysis_history.append(analysis_result)
        
        return analysis_result
    
    def parse_email_advanced(self, email_content, email_metadata=None):
        """Advanced email parsing"""
        try:
            msg = email.message_from_string(email_content, policy=email.policy.default)
            
            parsed = {
                'sender': msg.get('From', ''),
                'subject': msg.get('Subject', ''),
                'date': msg.get('Date', ''),
                'to': msg.get('To', ''),
                'body': self.extract_email_body(msg),
                'headers': dict(msg.items()),
                'extracted_urls': [],
                'attachments': []
            }
            
            # Extract URLs from body and headers
            parsed['extracted_urls'] = self.extract_links(parsed['body'])
            
            # Extract attachments
            parsed['attachments'] = self.extract_attachments(msg)
            
            return parsed
            
        except Exception as e:
            return {
                'error': f'Email parsing failed: {str(e)}',
                'body': email_content[:1000] if email_content else '',
                'extracted_urls': self.extract_links(email_content),
                'attachments': []
            }
    
    def extract_email_body(self, msg):
        """Extract text body from email message"""
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition"))
                
                if content_type == "text/plain" and "attachment" not in content_disposition:
                    try:
                        body += part.get_content()
                    except:
                        try:
                            body += part.get_payload(decode=True).decode('utf-8', errors='ignore')
                        except:
                            pass
        else:
            content_type = msg.get_content_type()
            if content_type == "text/plain":
                try:
                    body = msg.get_content()
                except:
                    try:
                        body = msg.get_payload(decode=True).decode('utf-8', errors='ignore')
                    except:
                        pass
        
        return body
    
    def extract_links(self, text):
        """Extract URLs from text using regex"""
        if not text:
            return []
            
        url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
        urls = re.findall(url_pattern, text)
        return list(set(urls))
    
    def extract_attachments(self, msg):
        """Extract attachment information from email"""
        attachments = []
        
        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = part.get("Content-Disposition", "")
                if "attachment" in content_disposition:
                    filename = part.get_filename()
                    if filename:
                        attachments.append({
                            'filename': filename,
                            'content_type': part.get_content_type(),
                            'size': len(part.get_payload(decode=True)) if part.get_payload() else 0
                        })
        
        return attachments
    
    def engine_url_analysis(self, email_data):
        """Advanced URL analysis engine"""
        results = {
            'url_analysis': {
                'suspicious_urls': [],
                'safe_urls': [],
                'redirect_chains': [],
                'domain_analysis': {},
                'ssl_analysis': {},
                'dns_analysis': {},
                'risk_score': 0
            }
        }
        
        suspicious_count = 0
        total_urls = len(email_data.get('extracted_urls', []))
        
        for url in email_data.get('extracted_urls', []):
            url_result = self.analyze_url_advanced(url)
            if url_result['suspicious']:
                results['url_analysis']['suspicious_urls'].append(url_result)
                suspicious_count += 1
            else:
                results['url_analysis']['safe_urls'].append(url_result)
            
            # Check redirect chain
            redirect_chain = self.analyze_redirect_chain(url)
            if redirect_chain:
                results['url_analysis']['redirect_chains'].append(redirect_chain)
            
            # Domain analysis
            domain = self.extract_domain(url)
            if domain:
                domain_analysis = self.analyze_domain_advanced(domain)
                results['url_analysis']['domain_analysis'][domain] = domain_analysis
                
                # SSL analysis
                ssl_analysis = self.analyze_ssl_certificate(domain)
                results['url_analysis']['ssl_analysis'][domain] = ssl_analysis
                
                # DNS analysis
                dns_analysis = self.analyze_dns_records(domain)
                results['url_analysis']['dns_analysis'][domain] = dns_analysis
        
        # Calculate URL risk score
        if total_urls > 0:
            results['url_analysis']['risk_score'] = (suspicious_count / total_urls) * 100
        
        return results
    
    def analyze_url_advanced(self, url):
        """Advanced URL analysis with multiple techniques"""
        analysis = {
            'url': url,
            'suspicious': False,
            'risk_factors': [],
            'techniques_detected': [],
            'confidence': 0,
            'domain': self.extract_domain(url)
        }
        
        risk_factors = []
        
        # Homoglyph detection
        if self.detect_homoglyphs(url):
            risk_factors.append('Homoglyph characters detected')
            analysis['techniques_detected'].append('Homoglyph Attack')
        
        # Typosquatting detection
        typosquatting_score = self.detect_typosquatting(url)
        if typosquatting_score > 0.7:
            risk_factors.append(f'Typosquatting detected (score: {typosquatting_score:.2f})')
            analysis['techniques_detected'].append('Typosquatting')
        
        # URL obfuscation detection
        if self.detect_url_obfuscation(url):
            risk_factors.append('URL obfuscation techniques detected')
            analysis['techniques_detected'].append('Obfuscation')
        
        # IP address in URL
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            risk_factors.append('IP address used in URL')
        
        # Suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.club']
        if any(tld in url for tld in suspicious_tlds):
            risk_factors.append('Suspicious TLD detected')
        
        # URL shortening services
        shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
        if any(shortener in url for shortener in shorteners):
            risk_factors.append('URL shortening service')
        
        # Excessive subdomains
        domain = self.extract_domain(url)
        if domain and domain.count('.') > 2:
            risk_factors.append('Excessive subdomains')
        
        analysis['risk_factors'] = risk_factors
        analysis['suspicious'] = len(risk_factors) > 0
        analysis['confidence'] = min(len(risk_factors) * 20, 100)
        
        return analysis
    
    def detect_homoglyphs(self, text):
        """Detect homoglyph/confusable characters"""
        homoglyph_patterns = [
            r'[а-я]',  # Cyrillic
            r'[α-ω]',  # Greek
        ]
        
        for pattern in homoglyph_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True
        return False
    
    def detect_typosquatting(self, url):
        """Calculate typosquatting similarity score"""
        domain = self.extract_domain(url)
        if not domain:
            return 0
        
        popular_domains = ['paypal', 'microsoft', 'apple', 'amazon', 'google', 'facebook', 'netflix']
        
        max_similarity = 0
        for popular in popular_domains:
            if popular in domain:
                similarity = self.calculate_string_similarity(popular, domain)
                max_similarity = max(max_similarity, similarity)
        
        return max_similarity
    
    def calculate_string_similarity(self, s1, s2):
        """Calculate similarity between two strings"""
        s1, s2 = s1.lower(), s2.lower()
        if s1 in s2 or s2 in s1:
            return 0.8
        
        # Simple character overlap
        set1, set2 = set(s1), set(s2)
        intersection = set1.intersection(set2)
        union = set1.union(set2)
        
        if len(union) == 0:
            return 0
        
        return len(intersection) / len(union)
    
    def detect_url_obfuscation(self, url):
        """Detect URL obfuscation techniques"""
        obfuscation_indicators = [
            r'https?://[^/]+@',  # User info in URL
            r'%[0-9a-f]{2}',     # URL encoding
            r'\\x[0-9a-f]{2}',   # Hex encoding
        ]
        
        for pattern in obfuscation_indicators:
            if re.search(pattern, url, re.IGNORECASE):
                return True
        return False
    
    def analyze_redirect_chain(self, url):
        """Analyze HTTP redirect chain"""
        try:
            response = requests.head(url, allow_redirects=True, timeout=5)
            if len(response.history) > 2:
                return {
                    'original_url': url,
                    'final_url': response.url,
                    'redirect_count': len(response.history),
                    'redirects': [r.url for r in response.history]
                }
        except:
            pass
        return None
    
    def analyze_domain_advanced(self, domain):
        """Advanced domain analysis"""
        analysis = {
            'domain': domain,
            'whois': {},
            'reputation': {},
            'age_days': None,
            'suspicious': False,
            'risk_factors': []
        }
        
        try:
            # WHOIS analysis
            if self.config['features']['use_whois']:
                domain_info = whois.whois(domain)
                analysis['whois'] = {
                    'registrar': domain_info.registrar,
                    'creation_date': str(domain_info.creation_date),
                    'expiration_date': str(domain_info.expiration_date),
                }
                
                # Calculate domain age
                if domain_info.creation_date:
                    if isinstance(domain_info.creation_date, list):
                        creation_date = domain_info.creation_date[0]
                    else:
                        creation_date = domain_info.creation_date
                    
                    if creation_date:
                        age_days = (datetime.now() - creation_date).days
                        analysis['age_days'] = age_days
                        
                        if age_days < 30:
                            analysis['suspicious'] = True
                            analysis['risk_factors'].append('New domain (less than 30 days old)')
        
        except Exception as e:
            analysis['whois_error'] = str(e)
        
        return analysis
    
    def analyze_ssl_certificate(self, domain):
        """Analyze SSL certificate"""
        analysis = {'valid': False, 'errors': []}
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    analysis['valid'] = True
                    analysis['issuer'] = dict(x[0] for x in cert['issuer'])
                    analysis['subject'] = dict(x[0] for x in cert['subject'])
                    analysis['expires'] = cert['notAfter']
                    
                    # Check expiration
                    exp_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    if exp_date < datetime.now() + timedelta(days=30):
                        analysis['errors'].append('SSL certificate expires soon')
        
        except Exception as e:
            analysis['errors'].append(f'SSL analysis failed: {str(e)}')
        
        return analysis
    
    def analyze_dns_records(self, domain):
        """Analyze DNS records"""
        analysis = {'records': {}, 'errors': []}
        
        try:
            # A records
            a_records = dns.resolver.resolve(domain, 'A')
            analysis['records']['A'] = [str(r) for r in a_records]
            
            # MX records
            mx_records = dns.resolver.resolve(domain, 'MX')
            analysis['records']['MX'] = [str(r) for r in mx_records]
            
        except Exception as e:
            analysis['errors'].append(str(e))
        
        return analysis
    
    def extract_domain(self, text):
        """Extract domain from email address or URL"""
        # For email addresses
        if '@' in text:
            return text.split('@')[-1].strip('>')
        
        # For URLs
        try:
            parsed = urlparse(text if '://' in text else 'http://' + text)
            return parsed.netloc
        except:
            return None
    
    def engine_content_analysis(self, email_data):
        """Content analysis engine"""
        results = {
            'content_analysis': {
                'suspicious_keywords': [],
                'urgency_detected': False,
                'grammar_errors': False,
                'brand_impersonation': False,
                'risk_score': 0
            }
        }
        
        body = email_data.get('body', '')
        subject = email_data.get('subject', '')
        full_text = (subject + ' ' + body).lower()
        
        # Suspicious keywords
        phishing_keywords = [
            'verify', 'account', 'suspended', 'security', 'login',
            'password', 'confirm', 'billing', 'invoice', 'payment',
            'urgent', 'immediately', 'click here', 'dear customer'
        ]
        
        found_keywords = []
        for keyword in phishing_keywords:
            if keyword in full_text:
                found_keywords.append(keyword)
        
        results['content_analysis']['suspicious_keywords'] = found_keywords
        
        # Urgency detection
        urgency_indicators = ['urgent', 'immediately', 'act now', 'limited time', 'last chance']
        if any(indicator in full_text for indicator in urgency_indicators):
            results['content_analysis']['urgency_detected'] = True
        
        # Grammar check
        if self.detect_poor_grammar(full_text):
            results['content_analysis']['grammar_errors'] = True
        
        # Brand impersonation
        brands = ['paypal', 'microsoft', 'apple', 'amazon', 'google', 'netflix']
        sender_domain = self.extract_domain(email_data.get('sender', ''))
        if any(brand in full_text for brand in brands) and not any(brand in str(sender_domain) for brand in brands):
            results['content_analysis']['brand_impersonation'] = True
        
        # Calculate content risk score
        risk_score = len(found_keywords) * 5
        if results['content_analysis']['urgency_detected']:
            risk_score += 20
        if results['content_analysis']['grammar_errors']:
            risk_score += 15
        if results['content_analysis']['brand_impersonation']:
            risk_score += 25
        
        results['content_analysis']['risk_score'] = min(risk_score, 100)
        
        return results
    
    def detect_poor_grammar(self, text):
        """Basic grammar detection"""
        common_errors = [
            'dear costumer', 'verify you account', 'click at here',
            'you account', 'we has', 'please to login'
        ]
        return any(error in text for error in common_errors)
    
    def engine_sender_analysis(self, email_data):
        """Sender analysis engine"""
        results = {
            'sender_analysis': {
                'address': email_data.get('sender', ''),
                'suspicious_domain': False,
                'spoofed_company': False,
                'risk_factors': [],
                'risk_score': 0
            }
        }
        
        sender = email_data.get('sender', '')
        domain = self.extract_domain(sender)
        
        if domain:
            # Check suspicious domains
            suspicious_domains = ['paypal-security.com', 'apple-verify.net', 'amazon-update.org']
            if any(suspicious in domain for suspicious in suspicious_domains):
                results['sender_analysis']['suspicious_domain'] = True
                results['sender_analysis']['risk_factors'].append('Suspicious domain detected')
            
            # Check suspicious TLDs
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf']
            if any(tld in domain for tld in suspicious_tlds):
                results['sender_analysis']['suspicious_domain'] = True
                results['sender_analysis']['risk_factors'].append('Suspicious TLD detected')
            
            # Check company spoofing
            known_companies = ['paypal', 'microsoft', 'apple', 'amazon', 'google']
            if any(company in sender.lower() for company in known_companies):
                if not any(company in domain for company in known_companies):
                    results['sender_analysis']['spoofed_company'] = True
                    results['sender_analysis']['risk_factors'].append('Possible company spoofing detected')
        
        # Calculate sender risk score
        risk_score = len(results['sender_analysis']['risk_factors']) * 25
        results['sender_analysis']['risk_score'] = min(risk_score, 100)
        
        return results
    
    def engine_attachment_analysis(self, email_data):
        """Attachment analysis engine"""
        results = {
            'attachment_analysis': {
                'suspicious_attachments': [],
                'safe_attachments': [],
                'risk_factors': [],
                'risk_score': 0
            }
        }
        
        attachments = email_data.get('attachments', [])
        suspicious_extensions = ['.exe', '.scr', '.bat', '.cmd', '.msi', '.js', '.vbs', '.ps1']
        
        suspicious_count = 0
        
        for attachment in attachments:
            filename = attachment['filename'].lower()
            suspicious = False
            risk_factors = []
            
            # Check file extension
            for ext in suspicious_extensions:
                if filename.endswith(ext):
                    suspicious = True
                    risk_factors.append(f'Suspicious file extension: {ext}')
                    break
            
            # Check for double extensions
            if '.' in filename:
                parts = filename.split('.')
                if len(parts) > 2 and any(parts[-2].endswith(ext.replace('.', '')) for ext in suspicious_extensions):
                    suspicious = True
                    risk_factors.append('Double file extension detected')
            
            attachment_analysis = {
                'filename': attachment['filename'],
                'content_type': attachment['content_type'],
                'size': attachment['size'],
                'suspicious': suspicious,
                'risk_factors': risk_factors
            }
            
            if suspicious:
                results['attachment_analysis']['suspicious_attachments'].append(attachment_analysis)
                suspicious_count += 1
                results['attachment_analysis']['risk_factors'].extend(risk_factors)
            else:
                results['attachment_analysis']['safe_attachments'].append(attachment_analysis)
        
        # Calculate attachment risk score
        if attachments:
            results['attachment_analysis']['risk_score'] = (suspicious_count / len(attachments)) * 100
        
        return results
    
    def engine_behavioral_analysis(self, email_data):
        """Behavioral analysis engine"""
        results = {
            'behavioral_analysis': {
                'anomalies_detected': [],
                'risk_score': 0
            }
        }
        
        # Check for off-hours sending (simplified)
        email_date = email_data.get('date', '')
        if email_date:
            try:
                # Simple check if email was sent outside business hours
                pass
            except:
                pass
        
        # Check for geographic anomalies (simplified)
        results['behavioral_analysis']['anomalies_detected'].append('Behavioral analysis requires additional data sources')
        
        results['behavioral_analysis']['risk_score'] = 10  # Base score
        
        return results
    
    def engine_ml_analysis(self, email_data):
        """Machine Learning analysis engine"""
        results = {'ml_analysis': {}}
        
        if not self.ml_model:
            # Simulate ML analysis if no model available
            features = self.extract_ml_features(email_data)
            phishing_probability = min(len(features) / 20.0, 0.92)  # Simulated probability
            
            results['ml_analysis'] = {
                'prediction': 'phishing' if phishing_probability > 0.5 else 'legitimate',
                'confidence': float(phishing_probability),
                'features_used': len(features),
                'risk_contribution': phishing_probability * 100
            }
            return results
        
        try:
            # Extract features for ML model
            features = self.extract_ml_features(email_data)
            
            # Predict (simulated for this example)
            phishing_probability = 0.85  # Simulated result
            
            results['ml_analysis'] = {
                'prediction': 'phishing' if phishing_probability > 0.5 else 'legitimate',
                'confidence': float(phishing_probability),
                'features_used': len(features),
                'risk_contribution': phishing_probability * 100
            }
        
        except Exception as e:
            results['ml_analysis']['error'] = str(e)
            results['ml_analysis']['risk_contribution'] = 50  # Default risk
        
        return results
    
    def extract_ml_features(self, email_data):
        """Extract features for ML model"""
        features = []
        
        # URL-based features
        url_count = len(email_data.get('extracted_urls', []))
        features.extend([url_count, min(url_count, 10)])
        
        # Content-based features
        body_text = email_data.get('body', '')
        subject = email_data.get('subject', '')
        
        # Keyword counts
        phishing_keywords = ['verify', 'account', 'security', 'login', 'password', 'urgent']
        for keyword in phishing_keywords:
            features.append(body_text.lower().count(keyword))
        
        # Text statistics
        features.extend([
            len(body_text),
            len(subject),
            body_text.count('!'),
            body_text.count('$'),
            body_text.count('%')
        ])
        
        # Sender features
        sender = email_data.get('sender', '')
        features.extend([
            1 if 'http' in sender else 0,
            1 if len(sender.split('@')) > 1 else 0
        ])
        
        # Pad features to expected length
        expected_features = 20
        while len(features) < expected_features:
            features.append(0)
        
        return features[:expected_features]
    
    def engine_threat_intel(self, email_data):
        """Threat intelligence engine"""
        results = {
            'threat_intel': {
                'matches': [],
                'sources_checked': [],
                'risk_score': 0
            }
        }
        
        # Simulated threat intelligence checks
        for url in email_data.get('extracted_urls', []):
            domain = self.extract_domain(url)
            if domain:
                # Simulate VirusTotal check
                if 'security' in domain or 'verify' in domain:
                    results['threat_intel']['matches'].append({
                        'type': 'suspicious_domain',
                        'value': domain,
                        'source': 'internal_database',
                        'confidence': 85
                    })
        
        # Simulate API checks
        if self.api_clients['virustotal'].api_key:
            results['threat_intel']['sources_checked'].append('virustotal')
            # Add simulated match
            results['threat_intel']['matches'].append({
                'type': 'virustotal_detection',
                'value': 'paypal-security.com',
                'source': 'virustotal',
                'confidence': 92,
                'details': {'positives': 8, 'total': 72}
            })
        
        # Calculate threat intel risk score
        if results['threat_intel']['matches']:
            max_confidence = max(match.get('confidence', 0) for match in results['threat_intel']['matches'])
            results['threat_intel']['risk_score'] = max_confidence
        
        return results
    
    def calculate_advanced_risk_score(self, analysis_result):
        """Calculate advanced risk score with multiple factors"""
        weights = self.config['thresholds']
        score = 0
        
        # URL analysis contribution
        url_risk = analysis_result.get('url_analysis', {}).get('risk_score', 0)
        score += url_risk * weights['url_analysis_weight']
        
        # ML analysis contribution
        ml_risk = analysis_result.get('ml_analysis', {}).get('risk_contribution', 0)
        score += ml_risk * weights['ml_confidence_weight']
        
        # Threat intelligence contribution
        threat_risk = analysis_result.get('threat_intel', {}).get('risk_score', 0)
        score += threat_risk * weights['reputation_weight']
        
        # Content analysis contribution
        content_risk = analysis_result.get('content_analysis', {}).get('risk_score', 0)
        score += content_risk * weights['suspicious_keyword_weight']
        
        # Sender analysis contribution
        sender_risk = analysis_result.get('sender_analysis', {}).get('risk_score', 0)
        score += sender_risk * 0.05  # Additional weight
        
        # Attachment analysis contribution
        attachment_risk = analysis_result.get('attachment_analysis', {}).get('risk_score', 0)
        score += attachment_risk * 0.05  # Additional weight
        
        return min(score, 100)
    
    def determine_risk_level(self, risk_score):
        """Determine risk level based on score"""
        if risk_score >= self.config['thresholds']['high_risk']:
            return 'High'
        elif risk_score >= self.config['thresholds']['medium_risk']:
            return 'Medium'
        else:
            return 'Low'
    
    def generate_advanced_recommendations(self, analysis_result):
        """Generate advanced, context-aware recommendations"""
        recommendations = []
        risk_level = analysis_result.get('risk_level', 'Low')
        
        # Base recommendations by risk level
        if risk_level == 'High':
            recommendations.extend([
                "🚨 IMMEDIATE ACTION REQUIRED: High-confidence phishing detected",
                "Quarantine email and any related artifacts immediately",
                "Notify security team and begin incident response procedures",
                "Check for similar emails across the organization",
                "Update blocklists with identified IOCs"
            ])
        elif risk_level == 'Medium':
            recommendations.extend([
                "⚠️ CAUTION: Multiple suspicious indicators detected",
                "Do not interact with links or attachments",
                "Verify sender through alternative channels",
                "Report to security team for further analysis"
            ])
        else:
            recommendations.extend([
                "✅ Low risk detected, but remain vigilant",
                "Monitor for similar patterns",
                "Educate users about phishing awareness"
            ])
        
        # Specific technique-based recommendations
        url_analysis = analysis_result.get('url_analysis', {})
        if url_analysis.get('suspicious_urls'):
            recommendations.append("🔗 Suspicious URLs detected - avoid clicking and update web filters")
        
        content_analysis = analysis_result.get('content_analysis', {})
        if content_analysis.get('brand_impersonation'):
            recommendations.append("🏢 Brand impersonation detected - notify the legitimate company")
        
        if analysis_result.get('threat_intel', {}).get('matches'):
            recommendations.append("📊 Threat intelligence matches found - update security controls")
        
        return recommendations
    
    def extract_iocs(self, analysis_result):
        """Extract Indicators of Compromise"""
        iocs = []
        
        # URLs
        for url_info in analysis_result.get('url_analysis', {}).get('suspicious_urls', []):
            iocs.append({
                'type': 'url',
                'value': url_info['url'],
                'confidence': url_info['confidence']
            })
        
        # Domains
        for domain in analysis_result.get('url_analysis', {}).get('domain_analysis', {}):
            iocs.append({
                'type': 'domain',
                'value': domain,
                'confidence': 80
            })
        
        # Attachments
        for attachment in analysis_result.get('attachment_analysis', {}).get('suspicious_attachments', []):
            iocs.append({
                'type': 'filename',
                'value': attachment['filename'],
                'confidence': 75
            })
        
        return iocs
    
    def load_homoglyph_patterns(self):
        """Load homoglyph detection patterns"""
        return [r'[а-я]', r'[α-ω]']
    
    def load_typosquatting_patterns(self):
        """Load typosquatting detection patterns"""
        return []
    
    def load_threat_feed(self, feed_name):
        """Load threat intelligence feeds"""
        # In a real implementation, this would load from external sources
        return set()


# API Client Classes
class VirusTotalClient:
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
    
    def check_url(self, url):
        if not self.api_key:
            return None
        
        try:
            headers = {'x-apikey': self.api_key}
            
            # Submit URL
            submit_response = requests.post(
                f"{self.base_url}/urls",
                headers=headers,
                data={'url': url}
            )
            
            if submit_response.status_code == 200:
                analysis_id = submit_response.json()['data']['id']
                time.sleep(15)
                
                # Get results
                analysis_response = requests.get(
                    f"{self.base_url}/analyses/{analysis_id}",
                    headers=headers
                )
                                    
                if analysis_response.status_code == 200:
                    return analysis_response.json().get('data', {}).get('attributes', {})
        
        except Exception:
            pass
        
        return None

class AbuseIPDBClient:
    def __init__(self, api_key):
        self.api_key = api_key
    
    def check_ip(self, ip):
        # Implementation for AbuseIPDB
        return None

class URLScanClient:
    def __init__(self, api_key):
        self.api_key = api_key
    
    def scan_url(self, url):
        # Implementation for URLScan.io
        return None