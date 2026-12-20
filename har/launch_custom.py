import os, sys, mongomock, pymongo
pymongo.MongoClient = mongomock.MongoClient            # in-memory Mongo, no Docker
sys.argv = ["uvicorn"]
CUSTOM = "/home/claude/work/r7/repo/lab-apps/custom"
sys.path.insert(0, CUSTOM)
import app                                             # registers lab_extensions
import uvicorn
uvicorn.run(app.main.app, host="127.0.0.1", port=int(os.environ["PORT"]), log_level="warning")
