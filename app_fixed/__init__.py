
import os
from flask import Flask

from .routes import bp
from .database import init_db


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ.get(
        "SECRET_KEY",
        "local-development-secret-change-before-deployment"
    )

    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.register_blueprint(bp)

    with app.app_context():
        init_db()

    return app
