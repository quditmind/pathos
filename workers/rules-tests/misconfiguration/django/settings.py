import os

# ruleid: governedcode.misconfig.django.debug-true
DEBUG = True
# ok: governedcode.misconfig.django.debug-true
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"

# ruleid: governedcode.misconfig.django.allowed-hosts-wildcard
ALLOWED_HOSTS = ["*"]
# ok: governedcode.misconfig.django.allowed-hosts-wildcard
ALLOWED_HOSTS = ["app.example.com"]

# ruleid: governedcode.misconfig.django.insecure-secret-key
SECRET_KEY = "django-insecure-test-fixture-not-a-real-key"
# ok: governedcode.misconfig.django.insecure-secret-key
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# ruleid: governedcode.misconfig.django.csrf-middleware-missing, governedcode.misconfig.django.security-middleware-missing
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
]

# ok: governedcode.misconfig.django.csrf-middleware-missing
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]

# ruleid: governedcode.misconfig.django.insecure-cookie-settings
SESSION_COOKIE_SECURE = False
# ruleid: governedcode.misconfig.django.insecure-cookie-settings
CSRF_COOKIE_SECURE = False
# ok: governedcode.misconfig.django.insecure-cookie-settings
SESSION_COOKIE_HTTPONLY = True

# ruleid: governedcode.misconfig.django.transport-security-disabled
SECURE_HSTS_SECONDS = 0
# ok: governedcode.misconfig.django.transport-security-disabled
SECURE_SSL_REDIRECT = True

# ruleid: governedcode.misconfig.django.cors-allow-all
CORS_ALLOW_ALL_ORIGINS = True
