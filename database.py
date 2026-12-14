"""MongoDB connection via motor (async driver).

Only the Render/Atlas database is used: locally the same MONGODB_URL is
loaded from habit-sync/.env, in production it comes from the Render
dashboard environment. Localhost MongoDB URLs are rejected.
"""
import logging
import os
from urllib.parse import urlparse

from dotenv import load_dotenv
from motor.motor_asyncio import AsyncIOMotorClient

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

logger = logging.getLogger("routinesync.db")

MONGODB_URL = os.environ.get("MONGODB_URL")
if not MONGODB_URL:
    raise RuntimeError(
        "MONGODB_URL is not set. Use the same Atlas database as Render: "
        "set it in habit-sync/.env locally or in the Render dashboard."
    )
if "127.0.0.1" in MONGODB_URL or "localhost" in MONGODB_URL.lower():
    raise RuntimeError(
        "Localhost MongoDB URLs are not allowed. Use the Render/Atlas MONGODB_URL."
    )

DATABASE_NAME = os.environ.get("DATABASE_NAME", "Routinesync")

client: AsyncIOMotorClient = AsyncIOMotorClient(MONGODB_URL)
db = client[DATABASE_NAME]

try:
    logger.info(
        "MongoDB configured host=%s database=%s",
        urlparse(MONGODB_URL).hostname,
        DATABASE_NAME,
    )
except Exception:
    logger.info("MongoDB configured database=%s", DATABASE_NAME)
