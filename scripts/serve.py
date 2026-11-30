"""Entry point: python -m scripts.serve  (or: uvicorn prism.api.app:app)"""
import uvicorn
from prism.config import settings

if __name__ == "__main__":
    uvicorn.run("prism.api.app:app", host=settings.host, port=settings.port,
                log_level="warning", access_log=False)
