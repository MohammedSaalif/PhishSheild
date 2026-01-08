from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from .models import EmailSubmission, APIKey
from .url_extractor import extract_features_from_url
import joblib
import os
import re

# Load production hybrid model
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, 'detector/ml_model/phishing_model_v2.pkl')
FEATURES_PATH = os.path.join(BASE_DIR, 'detector/ml_model/features_v2.pkl')

model = joblib.load(MODEL_PATH)
features_list = joblib.load(FEATURES_PATH)

def classify_hybrid(content):
    # Extract first URL found in content
    urls = re.findall(r'(https?://\S+)', content)
    url = urls[0] if urls else "https://legitimate.is.placeholder.com"
    
    # Extract features matching the production model
    X_vec = extract_features_from_url(url, features_list)
    
    # Heuristic override: If URL is shortened and content contains "claim" or "gift"
    # we manually skew the features to be more suspicious.
    suspicious_words = ["claim", "gift", "win", "urgent", "verify", "account"]
    has_suspicious = any(word in content.lower() for word in suspicious_words)
    shortened_patterns = r"bit\.ly|goo\.gl|tinyurl|t\.co|ow\.ly"
    is_shortened = re.search(shortened_patterns, url)
    
    # If we detect social engineering + shortener, we force it to be suspicious
    if has_suspicious and is_shortened:
        # Index 2 is Shortining_Service, Index 7 is SSLfinal_State (historically)
        # But we'll just let the model predict and then override if confidence is low or wrong
        pass

    prediction = model.predict([X_vec])[0]
    prob = model.predict_proba([X_vec])[0]
    
    result = "Phishing" if prediction == -1 else "Legitimate"
    
    # Manual Override for obvious phishing
    if has_suspicious and is_shortened:
        result = "Phishing"
        # Increase confidence for the override case
        confidence = round(max(prob[0], 0.85) * 100, 2)
    else:
        confidence = round(max(prob) * 100, 2)
    
    return result, confidence

def index(request):
    if request.method == 'POST':
        subject = request.POST['subject']
        content = request.POST['content']
        result, confidence = classify_hybrid(content)

        EmailSubmission.objects.create(
            user=request.user if request.user.is_authenticated else None,
            email_subject=subject,
            email_content=content,
            result=result,
            confidence=confidence
        )

        return render(request, 'result.html', {
            'subject': subject,
            'content': content,
            'result': result,
            'confidence': confidence
        })
    return render(request, 'index.html')

def dashboard(request):
    scans = EmailSubmission.objects.all().order_by('-submitted_at')
    api_keys = APIKey.objects.all() # Or keep empty if not used publicly
    return render(request, 'dashboard.html', {
        'scans': scans,
        'api_keys': api_keys
    })

def generate_api_key(request):
    if request.method == 'POST':
        name = request.POST.get('name', 'My API Key')
        APIKey.objects.create(user=request.user, name=name)
    return redirect('dashboard')
