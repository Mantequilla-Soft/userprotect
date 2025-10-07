"""
Database initialization script for UserProtect API v2.0
Creates initial users with roles and sample protected usernames
"""

import os
import sys
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Add src to path to import our modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from userprotect import models, auth
from userprotect.database import engine

def init_database():
    """Initialize database with v2.0 structure and sample data"""
    
    print("🚀 Initializing UserProtect API v2.0 Database...")
    
    # Create all tables
    models.Base.metadata.create_all(bind=engine)
    
    # Create session
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    
    try:
        # Create owner user if not exists
        owner_exists = db.query(models.User).filter(
            models.User.role == models.UserRole.OWNER
        ).first()
        
        if not owner_exists:
            print("👑 Creating owner user...")
            owner_user = models.User(
                username="admin",
                password_hash=auth.get_password_hash("admin123"),
                role=models.UserRole.OWNER,
                created_by="setup"
            )
            db.add(owner_user)
            print("  ✅ Owner: admin/admin123")
        
        # Create sample users
        sample_users = [
            {"username": "moderator", "role": models.UserRole.MODERATOR, "password": "moderator123"},
            {"username": "viewer", "role": models.UserRole.VIEWER, "password": "viewer123"},
        ]
        
        print("👥 Creating sample users...")
        for user_data in sample_users:
            existing = db.query(models.User).filter(
                models.User.username == user_data["username"]
            ).first()
            
            if not existing:
                sample_user = models.User(
                    username=user_data["username"],
                    password_hash=auth.get_password_hash(user_data["password"]),
                    role=user_data["role"],
                    created_by="admin"
                )
                db.add(sample_user)
                print(f"  ✅ {user_data['role'].value.capitalize()}: {user_data['username']}/{user_data['password']}")
        
        # Add sample protected usernames
        print("🛡️  Adding protected usernames...")
        sample_protected = [
            "bdhivesteem",  # Binance official account
            "thecrazygm",   # Your example
            "steemit",      # Official Steemit
            "hiveio",       # Official Hive
            "blocktrades",  # Popular witness
        ]
        
        for username in sample_protected:
            existing = db.query(models.ProtectedUsername).filter(
                models.ProtectedUsername.username == username
            ).first()
            
            if not existing:
                protected_name = models.ProtectedUsername(
                    username=username,
                    added_by="admin"
                )
                db.add(protected_name)
                print(f"  ✅ Protected: {username}")
        
        db.commit()
        
        # Show summary
        users = db.query(models.User).all()
        protected_count = db.query(models.ProtectedUsername).count()
        
        print("\n" + "="*50)
        print("🎉 DATABASE INITIALIZED SUCCESSFULLY!")
        print("="*50)
        
        print(f"\n📊 USERS ({len(users)}):")
        for user in users:
            print(f"  • {user.username} ({user.role.value})")
        
        print(f"\n🛡️  PROTECTED USERNAMES: {protected_count}")
        
        print("\n⚠️  IMPORTANT:")
        print("  • Change all default passwords in production!")
        print("  • Set SECRET_KEY environment variable")
        print("  • Configure CORS_ORIGINS for your frontend")
        
        print(f"\n🚀 Start the API: python3 start_api.py --port 8000")
        print(f"📖 Documentation: http://localhost:8000/docs")
        
    except Exception as e:
        print(f"❌ Error initializing database: {e}")
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    init_database()