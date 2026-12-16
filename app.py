"""noconfig entry point for WORMAKH RASAN."""
import os
import uvicorn

# The FastAPI module loads the project's .env before constructing the database.
from backend.app.main import app

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "3000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
