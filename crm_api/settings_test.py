import atexit
import os
import shutil
import tempfile
from pathlib import Path

_TEST_ENV_KEYS = (
    'DEBUG',
    'DATABASE_URL',
    'AWS_STORAGE_BUCKET_NAME',
    'AWS_ACCESS_KEY_ID',
    'AWS_SECRET_ACCESS_KEY',
)
_ORIGINAL_ENV = {key: os.environ.get(key) for key in _TEST_ENV_KEYS}

try:
    os.environ['DEBUG'] = 'True'
    os.environ['DATABASE_URL'] = ''
    os.environ['AWS_STORAGE_BUCKET_NAME'] = ''
    os.environ['AWS_ACCESS_KEY_ID'] = ''
    os.environ['AWS_SECRET_ACCESS_KEY'] = ''

    from crm_api.settings import *  # noqa: F401, F403
finally:
    for _key, _val in _ORIGINAL_ENV.items():
        if _val is None:
            os.environ.pop(_key, None)
        else:
            os.environ[_key] = _val

DEBUG = True
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': ':memory:',
    }
}

TEST_MEDIA_ROOT = Path(tempfile.mkdtemp(prefix='imobicrm_test_media_'))
atexit.register(shutil.rmtree, TEST_MEDIA_ROOT, True)
MEDIA_ROOT = TEST_MEDIA_ROOT

STORAGES = {
    'default': {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
        'OPTIONS': {'location': str(TEST_MEDIA_ROOT)},
    },
    'staticfiles': {
        'BACKEND': 'django.contrib.staticfiles.storage.StaticFilesStorage',
    },
}

CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': f'imobicrm-test-cache-{os.getpid()}',
    }
}

AWS_STORAGE_BUCKET_NAME = ''
AWS_ACCESS_KEY_ID = ''
AWS_SECRET_ACCESS_KEY = ''

PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.MD5PasswordHasher',
]
