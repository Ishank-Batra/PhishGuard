import re
import tldextract
import urllib.parse

def extract_url_features(url):
    features = {}

    # Basic length features
    features['url_length'] = len(url)
    features['has_ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0

    # Suspicious characters
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_underscores'] = url.count('_')
    features['num_slashes'] = url.count('/')
    features['num_at'] = url.count('@')
    features['num_percent'] = url.count('%')
    features['num_query_params'] = url.count('?')
    features['num_ampersand'] = url.count('&')
    features['num_hash'] = url.count('#')

    # HTTPS check
    features['has_https'] = 1 if url.startswith('https') else 0

    # Domain features
    extracted = tldextract.extract(url)
    domain = extracted.domain
    subdomain = extracted.subdomain

    features['domain_length'] = len(domain)
    features['subdomain_length'] = len(subdomain)
    features['has_subdomain'] = 1 if subdomain else 0

    # Suspicious keywords in URL
    suspicious_keywords = ['login', 'verify', 'update', 'secure', 'account',
                           'banking', 'confirm', 'password', 'signin', 'wallet',
                           'free', 'lucky', 'bonus', 'click', 'redirect']
    features['suspicious_keywords'] = sum(1 for word in suspicious_keywords if word in url.lower())

    # URL path depth
    parsed = urllib.parse.urlparse(url)
    features['path_depth'] = len([x for x in parsed.path.split('/') if x])

    return features