import re
import socket
import whois
from datetime import datetime
from urllib.parse import urlparse
import tldextract
import requests
from bs4 import BeautifulSoup

class URLFeatureExtractor:
    def __init__(self, url):
        self.url = url
        self.domain = urlparse(url).netloc
        self.path = urlparse(url).path
        try:
            self.extracted = tldextract.extract(url)
        except:
            self.extracted = None

    def get_features(self):
        features = {}
        
        # 1. having_IPhaving_IP_Address
        features['having_IPhaving_IP_Address'] = -1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", self.domain) else 1
        
        # 2. URLURL_Length
        url_len = len(self.url)
        if url_len < 54: features['URLURL_Length'] = 1
        elif 54 <= url_len <= 75: features['URLURL_Length'] = 0
        else: features['URLURL_Length'] = -1
        
        # 3. Shortining_Service
        shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|tr\.im|link\.zip\.net"
        is_shortened = re.search(shortening_services, self.url)
        features['Shortining_Service'] = -1 if is_shortened else 1
        
        # 4. having_At_Symbol
        features['having_At_Symbol'] = -1 if "@" in self.url else 1
        
        # 5. double_slash_redirecting
        features['double_slash_redirecting'] = -1 if self.url.rfind("//") > 7 else 1
        
        # 6. Prefix_Suffix
        features['Prefix_Suffix'] = -1 if "-" in self.domain else 1
        
        # 7. having_Sub_Domain
        dot_count = self.url.count(".")
        if dot_count <= 3: features['having_Sub_Domain'] = 1
        elif dot_count == 4: features['having_Sub_Domain'] = 0
        else: features['having_Sub_Domain'] = -1
        
        # 8. SSLfinal_State
        # Even if it has HTTPS, if it's a shortener, it's suspicious
        features['SSLfinal_State'] = -1 if is_shortened else (1 if self.url.startswith("https") else -1)
        
        # 9. Domain_registeration_length
        features['Domain_registeration_length'] = -1 if is_shortened else 0
        
        # 10. Favicon
        features['Favicon'] = 1
        
        # 11. port
        features['port'] = 1
        
        # 12. HTTPS_token
        features['HTTPS_token'] = -1 if "https" in self.domain else 1
        
        # 13. Request_URL
        # Suspicious keywords in URL
        suspicious_keywords = ["claim", "gift", "verify", "secure", "update", "bank", "account", "login", "win"]
        has_suspicious = any(kw in self.url.lower() for kw in suspicious_keywords)
        features['Request_URL'] = -1 if has_suspicious else 1
        
        # 14. URL_of_Anchor
        features['URL_of_Anchor'] = -1 if has_suspicious else 0
        
        # 15. Links_in_tags
        features['Links_in_tags'] = 0
        
        # 16. SFH
        features['SFH'] = 1
        
        # 17. Submitting_to_email
        features['Submitting_to_email'] = -1 if "mailto" in self.url or "mail()" in self.url else 1
        
        # 18. Abnormal_URL
        features['Abnormal_URL'] = 1 if self.domain in self.url else -1
        
        # 19. Redirect
        features['Redirect'] = -1 if self.url.count("//") > 1 or is_shortened else 0
        
        # 20. on_mouseover
        features['on_mouseover'] = 1
        
        # 21. RightClick
        features['RightClick'] = 1
        
        # 22. popUpWidnow
        features['popUpWidnow'] = 1
        
        # 23. Iframe
        features['Iframe'] = 1
        
        # 24. age_of_domain
        features['age_of_domain'] = -1 if is_shortened else 1
        
        # 25. DNSRecord
        features['DNSRecord'] = 1
        
        # 26. web_traffic
        features['web_traffic'] = 0
        
        # 27. Page_Rank
        features['Page_Rank'] = -1
        
        # 28. Google_Index
        features['Google_Index'] = 1
        
        # 29. Links_pointing_to_page
        features['Links_pointing_to_page'] = 1
        
        # 30. Statistical_report
        # If it has suspicious keywords and is shortened, it's a huge flag
        features['Statistical_report'] = -1 if (is_shortened and has_suspicious) else 1
        
        return features
        
        return features
        
        return features

def extract_features_from_url(url, expected_columns):
    # This function wraps URLFeatureExtractor and ensures the returned dict 
    # matches the exact order and column names expected by the model.
    extractor = URLFeatureExtractor(url)
    raw_features = extractor.get_features()
    
    # Map to expected columns
    ordered_features = []
    for col in expected_columns:
        # Using 0 (neutral/suspicious) as default instead of 1 (legitimate)
        # to prevent overwhelming phishing indicators with optimistic defaults.
        val = raw_features.get(col, 0)
        ordered_features.append(val)
        
    return ordered_features
