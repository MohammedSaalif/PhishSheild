from django.db import models
from django.contrib.auth.models import User
import uuid

class EmailSubmission(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    email_subject = models.CharField(max_length=200)
    email_content = models.TextField()
    submitted_at = models.DateTimeField(auto_now_add=True)
    result = models.CharField(max_length=50)
    confidence = models.FloatField()

class APIKey(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    key = models.CharField(max_length=100, unique=True, default=uuid.uuid4)
    name = models.CharField(max_length=100)
    created_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return f"{self.name} ({self.user.username})"
