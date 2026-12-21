import gc
import os

from .server import serve

# The state is a large graph of plain dicts and lists without reference cycles: reference counting frees
# it. Full cyclic collections over a heap of hundreds of MB take 0.3-0.5 s and stall every request, so the
# collector runs rarely (young objects only, in big batches; the older generations are never scanned).
gc.set_threshold(200000, 1000000, 1000000)

serve(int(os.environ.get("PORT", "8080")), os.environ.get("DATA_DIR", "/data"))
