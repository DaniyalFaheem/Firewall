from config import Config
from modules.database import DatabaseManager


if __name__ == "__main__":
    db = DatabaseManager(Config.DB_PATH)
    db.init_schema()
    print(f"Database initialized at: {Config.DB_PATH}")
