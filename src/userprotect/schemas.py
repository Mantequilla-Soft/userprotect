"""
Pydantic schemas for UserProtect API
"""

from pydantic import BaseModel, validator
from typing import Optional, List
from datetime import datetime
from .models import UserRole


# Authentication schemas
class UserLogin(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class TokenRefresh(BaseModel):
    refresh_token: str


# User schemas
class UserBase(BaseModel):
    username: str
    email: Optional[str] = None


class UserCreate(BaseModel):
    username: str
    email: Optional[str] = None
    password: str
    role: UserRole = UserRole.VIEWER
    
    @validator('username')
    def username_alphanumeric(cls, v):
        if not v.replace('_', '').replace('-', '').isalnum():
            raise ValueError('Username must be alphanumeric (underscores and hyphens allowed)')
        if len(v) < 3:
            raise ValueError('Username must be at least 3 characters')
        return v.lower()


class UserUpdate(BaseModel):
    email: Optional[str] = None
    is_active: Optional[bool] = None
    role: Optional[UserRole] = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str
    
    @validator('new_password')
    def password_length(cls, v):
        if len(v) < 6:
            raise ValueError('Password must be at least 6 characters')
        return v


class UserResponse(BaseModel):
    id: int
    username: str
    email: Optional[str]
    role: UserRole
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime]
    created_by: Optional[str]
    
    class Config:
        from_attributes = True


class UserListResponse(BaseModel):
    users: List[UserResponse]
    total: int


# Protected username schemas
class ProtectedUsernameCreate(BaseModel):
    username: str
    
    @validator('username')
    def username_valid(cls, v):
        if not v.replace('_', '').replace('-', '').replace('.', '').isalnum():
            raise ValueError('Username must be alphanumeric (underscores, hyphens, dots allowed)')
        if len(v) < 2:
            raise ValueError('Username must be at least 2 characters')
        return v.lower().strip()


class ProtectedUsernameResponse(BaseModel):
    id: int
    username: str
    created_at: datetime
    added_by: Optional[str]
    
    class Config:
        from_attributes = True


class ProtectedUsernameListResponse(BaseModel):
    protected_usernames: List[str]
    total: int
    details: Optional[List[ProtectedUsernameResponse]] = None


# Check username schemas
class UsernameCheck(BaseModel):
    username: str


class UsernameCheckResponse(BaseModel):
    username: str
    allowed: bool
    message: str
    similarity_score: Optional[float] = None
    matched_against: Optional[List[str]] = None


# API response schemas
class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    detail: str


# Stats schemas (for admin dashboard)
class ApiStats(BaseModel):
    total_protected_names: int
    total_users: int
    total_checks_today: Optional[int] = None
    recent_additions: List[ProtectedUsernameResponse]