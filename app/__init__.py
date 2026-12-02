"""
Flask Web Application Factory for SentinelAI NIDS.
"""

import logging
from flask import Flask

import config
from src.database.db_manager import DatabaseManager
from src.detection.engine import HybridIntrusionEngine
from src.ml.predictor import NIDSPredictor


def _configure_logging() -> None:
    log_file = config.LOGS_DIR / "nids_app.log"
    logging.basicConfig(
        level=getattr(logging, config.LOG_LEVEL, logging.INFO),
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def create_app() -> Flask:
    _configure_logging()
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    db = DatabaseManager()
    predictor = NIDSPredictor()
    engine = HybridIntrusionEngine(db=db, predictor=predictor)

    app.extensions["nids_db"] = db
    app.extensions["nids_predictor"] = predictor
    app.extensions["nids_engine"] = engine

    from app.routes import bp as nids_bp
    app.register_blueprint(nids_bp)

    return app
