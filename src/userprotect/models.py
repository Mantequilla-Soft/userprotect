"""
Database models for UserProtect API
"""

from sqlalchemy import Column, Integer, String, DateTime, Boolean, Enum
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.sql import func
import enum

Base = declarative_base()


class UserRole(str, enum.Enum):
    """User roles for access control"""
    VIEWER = "viewer"        # Can only read protected names
    MODERATOR = "moderator"  # Can read + add/remove protected names
    ADMIN = "admin"          # Can manage users + protected names
    OWNER = "owner"          # Can promote users to admin (highest level)


class ProtectedUsername(Base):
    """Model for storing protected usernames"""
    __tablename__ = "protected_usernames"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    added_by = Column(String(50), nullable=True)  # Track who added it
    
    def __repr__(self):
        return f"<ProtectedUsername(username='{self.username}')>"


class User(Base):
    """Model for storing users with roles"""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.VIEWER, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_login = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String(50), nullable=True)  # Track who created this user
    
    def __repr__(self):
        return f"<User(username='{self.username}', role='{self.role}')>"


class AdminUser(Base):
    """Legacy model - kept for backwards compatibility"""
    __tablename__ = "admin_users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    def __repr__(self):
        return f"<AdminUser(username='{self.username}')>"