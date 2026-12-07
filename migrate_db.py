
import sqlite3
from pathlib import Path

db_path = Path("instance/container_security.db")

connection = sqlite3.connect(db_path)
cursor = connection.cursor()

# Inspect the existing table
cursor.execute("PRAGMA table_info(risk_assessments)")
columns = [row[1] for row in cursor.fetchall()]

print("Existing columns:", columns)

# Add the missing column without deleting existing records
if "deployment_context" not in columns:
    cursor.execute("""
        ALTER TABLE risk_assessments
        ADD COLUMN deployment_context JSON NOT NULL DEFAULT '{}'
    """)
    connection.commit()
    print("Migration successful: deployment_context added.")
else:
    print("Migration not required: column already exists.")

# Verify the updated table
cursor.execute("PRAGMA table_info(risk_assessments)")
print("Updated columns:", [row[1] for row in cursor.fetchall()])

connection.close()
