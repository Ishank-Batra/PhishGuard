from flask import Flask, render_template, request, jsonify
import joblib
import pandas as pd
import tldextract
import re
import urllib.parse

app = Flask(__name__)

model = joblib.load('model/phishguard_model.pkl')
feature_names = joblib.load('model/feature_names.pkl')

def extract_features_for_model(url):
    features = {}

    extracted = tldextract.extract(url)
    domain = extracted.domain
    subdomain = extracted.subdomain
    tld = extracted.suffix
    parsed = urllib.parse.urlparse(url)
    path = parsed.path

    features['length_url'] = len(url)
    features['length_hostname'] = len(domain)
    features['ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0
    features['nb_dots'] = url.count('.')
    features['nb_hyphens'] = url.count('-')
    features['nb_at'] = url.count('@')
    features['nb_qm'] = url.count('?')
    features['nb_and'] = url.count('&')
    features['nb_or'] = url.count('|')
    features['nb_eq'] = url.count('=')
    features['nb_underscore'] = url.count('_')
    features['nb_tilde'] = url.count('~')
    features['nb_percent'] = url.count('%')
    features['nb_slash'] = url.count('/')
    features['nb_star'] = url.count('*')
    features['nb_colon'] = url.count(':')
    features['nb_comma'] = url.count(',')
    features['nb_semicolumn'] = url.count(';')
    features['nb_dollar'] = url.count('$')
    features['nb_space'] = url.count(' ')
    features['nb_www'] = url.lower().count('www')
    features['nb_com'] = url.lower().count('.com')
    features['nb_dslash'] = url.count('//')
    features['http_in_path'] = 1 if 'http' in path else 0
    features['https_token'] = 1 if url.startswith('https') else 0

    digits_url = sum(c.isdigit() for c in url)
    features['ratio_digits_url'] = digits_url / len(url) if len(url) > 0 else 0
    digits_host = sum(c.isdigit() for c in domain)
    features['ratio_digits_host'] = digits_host / len(domain) if len(domain) > 0 else 0

    features['punycode'] = 1 if 'xn--' in url else 0
    features['port'] = 1 if parsed.port else 0
    features['tld_in_path'] = 1 if tld in path else 0
    features['tld_in_subdomain'] = 1 if tld in subdomain else 0
    features['abnormal_subdomain'] = 1 if re.search(r'(w+[0-9]|w[0-9]+)', subdomain) else 0
    features['nb_subdomains'] = len(subdomain.split('.')) if subdomain else 0
    features['prefix_suffix'] = 1 if '-' in domain else 0
    features['random_domain'] = 0
    features['shortening_service'] = 1 if any(s in url for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']) else 0
    features['path_extension'] = 1 if re.search(r'\.\w{2,4}$', path) else 0
    features['nb_redirection'] = url.count('//')
    features['nb_external_redirection'] = 0

    words = re.split(r'\W+', url)
    words = [w for w in words if w]
    features['length_words_raw'] = len(words)
    features['char_repeat'] = sum(1 for w in words if len(w) > 0 and max(w.count(c) for c in set(w)) > 3)
    features['shortest_words_raw'] = min(len(w) for w in words) if words else 0
    features['shortest_word_host'] = min(len(w) for w in domain.split('.') if w) if domain else 0
    path_words = [w for w in path.split('/') if w]
    features['shortest_word_path'] = min(len(w) for w in path_words) if path_words else 0
    features['longest_words_raw'] = max(len(w) for w in words) if words else 0
    features['longest_word_host'] = max(len(w) for w in domain.split('.') if w) if domain else 0
    features['longest_word_path'] = max(len(w) for w in path_words) if path_words else 0
    features['avg_words_raw'] = sum(len(w) for w in words) / len(words) if words else 0
    features['avg_word_host'] = sum(len(w) for w in domain.split('.') if w) / len(domain.split('.')) if domain else 0
    features['avg_word_path'] = sum(len(w) for w in path_words) / len(path_words) if path_words else 0

    phish_keywords = ['login', 'verify', 'update', 'secure', 'account',
                      'banking', 'confirm', 'password', 'signin', 'wallet',
                      'free', 'lucky', 'bonus', 'click', 'redirect']
    features['phish_hints'] = sum(1 for word in phish_keywords if word in url.lower())
    features['domain_in_brand'] = 0
    features['brand_in_subdomain'] = 0
    features['brand_in_path'] = 0
    features['suspecious_tld'] = 1 if tld in ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top'] else 0
    features['statistical_report'] = 0
    features['nb_hyperlinks'] = 0
    features['ratio_intHyperlinks'] = 0
    features['ratio_extHyperlinks'] = 0
    features['ratio_nullHyperlinks'] = 0
    features['nb_extCSS'] = 0
    features['ratio_intRedirection'] = 0
    features['ratio_extRedirection'] = 0
    features['ratio_intErrors'] = 0
    features['ratio_extErrors'] = 0
    features['login_form'] = 0
    features['external_favicon'] = 0
    features['links_in_tags'] = 0
    features['submit_email'] = 0
    features['ratio_intMedia'] = 0
    features['ratio_extMedia'] = 0
    features['sfh'] = 0
    features['iframe'] = 0
    features['popup_window'] = 0
    features['safe_anchor'] = 0
    features['onmouseover'] = 0
    features['right_clic'] = 0
    features['empty_title'] = 0
    features['domain_in_title'] = 0
    features['domain_with_copyright'] = 0
    features['whois_registered_domain'] = 1
    features['domain_registration_length'] = 1
    features['domain_age'] = 1
    features['web_traffic'] = 1
    features['dns_record'] = 1
    features['google_index'] = 1
    features['page_rank'] = 4

    return pd.DataFrame([[features.get(f, 0) for f in feature_names]], columns=feature_names)


def get_risk_level(phish_score, url):
    """
    Smart risk classification that doesn't just rely on raw ML score.
    Combines ML score with rule-based checks for better accuracy.
    """
    extracted = tldextract.extract(url)
    domain = extracted.domain
    subdomain = extracted.subdomain
    tld = extracted.suffix

    # Known safe domains — whitelist
    trusted_domains = [
        'google', 'github', 'microsoft', 'apple', 'amazon', 'facebook',
        'twitter', 'instagram', 'linkedin', 'youtube', 'wikipedia',
        'stackoverflow', 'reddit', 'netflix', 'spotify', 'adobe',
        'dropbox', 'slack', 'zoom', 'cloudflare', 'openai', 'anthropic'
    ]

    # Hard red flags — always suspicious regardless of ML score
    red_flags = []
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        red_flags.append('IP address used instead of domain')
    if any(s in url for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']):
        red_flags.append('URL shortener detected')
    if tld in ['tk', 'ml', 'ga', 'cf', 'gq']:
        red_flags.append('Suspicious free TLD')
    if '@' in url:
        red_flags.append('@ symbol in URL')
    if url.count('-') > 3:
        red_flags.append('Excessive hyphens in URL')
    if not url.startswith('https'):
        red_flags.append('No HTTPS')

    phish_keywords = ['login', 'verify', 'update', 'secure', 'account',
                      'banking', 'confirm', 'password', 'signin', 'wallet']
    found_keywords = [w for w in phish_keywords if w in url.lower()]
    if len(found_keywords) >= 2:
        red_flags.append(f'Suspicious keywords: {", ".join(found_keywords)}')

    # Check if trusted domain
    is_trusted = domain.lower() in trusted_domains and not subdomain.count('.') > 1

    # Final classification logic
    if is_trusted and len(red_flags) == 0:
        return 'safe', 'SAFE', red_flags
    elif len(red_flags) >= 3 or (phish_score >= 80 and len(red_flags) >= 1):
        return 'danger', 'PHISHING DETECTED', red_flags
    elif phish_score >= 70 or len(red_flags) >= 2:
        return 'warning', 'SUSPICIOUS', red_flags
    elif phish_score >= 50 or len(red_flags) >= 1:
        return 'caution', 'PROCEED WITH CAUTION', red_flags
    else:
        return 'safe', 'LOOKS SAFE', red_flags


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'No URL provided'})

    if not url.startswith('http'):
        url = 'http://' + url

    try:
        features = extract_features_for_model(url)
        probability = model.predict_proba(features)[0]
        phish_score = round(float(probability[1]) * 100, 2)

        risk_level, label, red_flags = get_risk_level(phish_score, url)

        return jsonify({
            'url': url,
            'result': risk_level,
            'label': label,
            'phish_score': phish_score,
            'red_flags': red_flags
        })
    except Exception as e:
        return jsonify({'error': str(e)})

def analyze_email(email_text):
    red_flags = []
    score = 0

    text_lower = email_text.lower()

    # Urgency language
    urgency_words = ['urgent', 'immediately', 'act now', 'within 24 hours',
                     'account suspended', 'verify now', 'click here', 'limited time',
                     'your account will be', 'confirm your identity', 'unusual activity',
                     'security alert', 'action required', 'expire', 'suspended']
    found_urgency = [w for w in urgency_words if w in text_lower]
    if len(found_urgency) >= 2:
        red_flags.append(f'Urgency language detected: "{", ".join(found_urgency[:3])}"')
        score += 30

    # Suspicious sender patterns
    sender_match = re.search(r'from[:\s]+([^\n\r]+)', text_lower)
    if sender_match:
        sender = sender_match.group(1)
        free_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']
        legit_brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google',
                        'netflix', 'bank', 'chase', 'hdfc', 'sbi', 'icici']
        brand_found = [b for b in legit_brands if b in text_lower]
        sender_free = any(d in sender for d in free_domains)
        if brand_found and sender_free:
            red_flags.append(f'Spoofed sender: claims to be {brand_found[0]} but uses free email domain')
            score += 35

    # Suspicious links in email body
    urls = re.findall(r'https?://[^\s<>"]+', email_text)
    suspicious_url_count = 0
    for url in urls:
        extracted = tldextract.extract(url)
        if any(kw in url.lower() for kw in ['login', 'verify', 'secure', 'account', 'confirm']):
            suspicious_url_count += 1
    if suspicious_url_count > 0:
        red_flags.append(f'{suspicious_url_count} suspicious link(s) found in email body')
        score += 25

    # Too many links overall
    if len(urls) > 5:
        red_flags.append(f'Unusually high number of links: {len(urls)}')
        score += 10

    # Password/credential requests
    credential_words = ['password', 'credit card', 'social security', 'ssn',
                        'bank account', 'pin', 'cvv', 'date of birth', 'otp']
    found_credentials = [w for w in credential_words if w in text_lower]
    if found_credentials:
        red_flags.append(f'Requests sensitive info: {", ".join(found_credentials[:3])}')
        score += 30

    # Threats
    threat_words = ['legal action', 'police', 'arrested', 'penalty', 'fine',
                    'lawsuit', 'terminated', 'disabled', 'blocked']
    found_threats = [w for w in threat_words if w in text_lower]
    if found_threats:
        red_flags.append(f'Threatening language: "{", ".join(found_threats[:2])}"')
        score += 20

    # Generic greeting
    if any(g in text_lower for g in ['dear customer', 'dear user', 'dear account holder', 'dear member']):
        red_flags.append('Generic greeting used instead of your name')
        score += 10

    # Classify
    score = min(score, 100)
    if score >= 60:
        risk_level, label = 'danger', 'PHISHING EMAIL DETECTED'
    elif score >= 35:
        risk_level, label = 'warning', 'SUSPICIOUS EMAIL'
    elif score >= 15:
        risk_level, label = 'caution', 'PROCEED WITH CAUTION'
    else:
        risk_level, label = 'safe', 'EMAIL LOOKS SAFE'

    return risk_level, label, red_flags, score


@app.route('/analyze_email', methods=['POST'])
def email_predict():
    data = request.get_json()
    email_text = data.get('email', '').strip()

    if not email_text:
        return jsonify({'error': 'No email content provided'})

    try:
        risk_level, label, red_flags, score = analyze_email(email_text)
        return jsonify({
            'result': risk_level,
            'label': label,
            'red_flags': red_flags,
            'score': score
        })
    except Exception as e:
        return jsonify({'error': str(e)})

if __name__ == '__main__':
    app.run(debug=True)