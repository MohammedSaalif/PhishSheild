from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .models import APIKey, EmailSubmission
from .url_extractor import extract_features_from_url
import joblib
import os
import re

# Load production model
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, 'detector/ml_model/phishing_model_v2.pkl')
FEATURES_PATH = os.path.join(BASE_DIR, 'detector/ml_model/features_v2.pkl')

model = joblib.load(MODEL_PATH)
features_list = joblib.load(FEATURES_PATH)

class PhishScanAPI(APIView):
    def post(self, request):
        # 1. API Key Authentication
        api_key_str = request.headers.get('X-API-KEY')
        if not api_key_str:
            return Response({"error": "API Key required (X-API-KEY header)"}, status=status.HTTP_401_UNAUTHORIZED)
        
        try:
            api_key_obj = APIKey.objects.get(key=api_key_str, is_active=True)
        except APIKey.DoesNotExist:
            return Response({"error": "Invalid or inactive API Key"}, status=status.HTTP_401_UNAUTHORIZED)

        # 2. Extract input
        content = request.data.get('content', '')
        # Extract first URL found in content if no explicit URL is provided
        url = request.data.get('url', '')
        if not url:
            urls = re.findall(r'(https?://\S+)', content)
            url = urls[0] if urls else ""

        if not url:
            return Response({"error": "No URL provided or found in content"}, status=status.HTTP_400_BAD_REQUEST)

        # 3. Hybrid Classification
        # Extract features matching the production model
        extracted_features = extract_features_from_url(url, features_list)
        
        # Predict
        prediction = model.predict([extracted_features])[0]
        prob = model.predict_proba([extracted_features])[0]
        
        # Maps -1 to Phishing, 1 to Legitimate based on Dataset
        result_str = "Phishing" if prediction == -1 else "Legitimate"
        confidence = round(max(prob) * 100, 2)

        # 4. Log the scan
        EmailSubmission.objects.create(
            user=api_key_obj.user,
            email_subject="API Scan",
            email_content=f"URL: {url}\nContent: {content}",
            result=result_str,
            confidence=confidence
        )

        return Response({
            "status": "success",
            "url": url,
            "prediction": result_str,
            "confidence": f"{confidence}%",
            "threat_level": "high" if result_str == "Phishing" else "low",
            "metadata": {
                "scan_id": uuid_placeholder_logic(), # simplified
                "engine": "PhishShield-V2-Hybrid"
            }
        })

def uuid_placeholder_logic():
    import uuid
    return str(uuid.uuid4())
