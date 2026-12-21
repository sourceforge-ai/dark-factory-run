import os

from .server import serve

serve(int(os.environ.get("PORT", "8080")), os.environ.get("DATA_DIR", "/data"))
