"""
UserProtect API - Hive Username Protection Service

A FastAPI application that protects against typosquatting attacks on the Hive blockchain
by checking if requested usernames are too similar to protected usernames.
"""

import os
from datetime import datetime, timezone
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, status, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from sqlalchemy.orm import Session
from typing import List, Optional

# Load environment variables
load_dotenv()

from . import models, database, hive_checker, auth, schemas
from .database import get_db

# Configuration from environment variables
API_TITLE = os.getenv("API_TITLE", "UserProtect API")
API_DESCRIPTION = os.getenv("API_DESCRIPTION", "Protect against Hive blockchain username typosquatting")
API_VERSION = os.getenv("API_VERSION", "1.0.0")
SIMILARITY_THRESHOLD = float(os.getenv("SIMILARITY_THRESHOLD", "0.8"))
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "").split(",") if os.getenv("CORS_ORIGINS") else ["*"]

# Rate limiting
limiter = Limiter(key_func=get_remote_address)

# Initialize FastAPI app
app = FastAPI(
    title=API_TITLE,
    description=API_DESCRIPTION,
    version=API_VERSION
)

# Add rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

# Create database tables
models.Base.metadata.create_all(bind=database.engine)

import os
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session
from typing import List, Dict
import secrets
import hashlib

# Load environment variables
load_dotenv()
import hashlib

from . import models, database, hive_checker
from .database import get_db

# Configuration from environment variables
API_TITLE = os.getenv("API_TITLE", "UserProtect API")
API_DESCRIPTION = os.getenv("API_DESCRIPTION", "Protect against Hive blockchain username typosquatting")
API_VERSION = os.getenv("API_VERSION", "1.0.0")
SIMILARITY_THRESHOLD = float(os.getenv("SIMILARITY_THRESHOLD", "0.8"))

# Initialize FastAPI app
app = FastAPI(
    title=API_TITLE,
    description=API_DESCRIPTION,
    version=API_VERSION
)

# Security
security = HTTPBasic()

def simple_hash_password(password: str) -> str:
    """Simple password hashing"""
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password"""
    return simple_hash_password(plain_password) == hashed_password

# Create database tables
models.Base.metadata.create_all(bind=database.engine)


def verify_admin(credentials: HTTPBasicCredentials = Depends(security), db: Session = Depends(get_db)):
    """Verify admin credentials"""
    admin_user = db.query(models.AdminUser).filter(
        models.AdminUser.username == credentials.username
    ).first()
    
    if not admin_user or not verify_password(credentials.password, admin_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return admin_user


# =============================================================================
# PUBLIC ENDPOINTS (No Authentication Required)
# =============================================================================

@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "message": "UserProtect API - Hive Username Protection Service",
        "version": API_VERSION,
        "documentation": "/docs",
        "endpoints": {
            "public": {
                "check": "POST /check - Check if username is similar to protected names",
                "health": "GET /health - API health status"
            },
            "auth": {
                "login": "POST /auth/login - Login to get JWT tokens",
                "refresh": "POST /auth/refresh - Refresh access token",
                "me": "GET /auth/me - Get current user info"
            },
            "protected": {
                "names": "GET/POST/DELETE /protected - Manage protected usernames",
                "users": "GET/POST/PUT/DELETE /users - Manage users (admin only)"
            }
        }
    }


@app.get("/health")
async def health_check(db: Session = Depends(get_db)):
    """Health check endpoint"""
    try:
        # Check database connection
        db.execute("SELECT 1")
        protected_count = db.query(models.ProtectedUsername).count()
        user_count = db.query(models.User).count()
        
        return {
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "database": "connected",
            "stats": {
                "protected_usernames": protected_count,
                "total_users": user_count
            }
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database connection failed: {str(e)}"
        )


@app.post("/check", response_model=schemas.UsernameCheckResponse)
async def check_username(
    request_data: schemas.UsernameCheck,
    db: Session = Depends(get_db)
):
    """
    Check if a username is too similar to protected usernames
    
    **Public endpoint - no authentication required**
    
    Returns:
        - `allowed: false` if username is too similar to protected names
        - `allowed: true` if username is safe to use
    """
    username = request_data.username.lower().strip()
    
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    
    # Get all protected usernames
    protected_names = db.query(models.ProtectedUsername).all()
    protected_list = [name.username for name in protected_names]
    
    # Check similarity using Hive nectar library
    is_similar = hive_checker.check_similarity(username, protected_list, threshold=SIMILARITY_THRESHOLD)
    
    return schemas.UsernameCheckResponse(
        username=username,
        allowed=not is_similar,
        message="Username too similar to protected names" if is_similar else "Username is safe"
    )


# =============================================================================
# AUTHENTICATION ENDPOINTS
# =============================================================================

@app.post("/auth/login", response_model=schemas.Token)
async def login(
    user_credentials: schemas.UserLogin,
    db: Session = Depends(get_db)
):
    """
    Authenticate user and return JWT tokens
    
    Returns access token (30 min) and refresh token (7 days)
    """
    user = auth.authenticate_user(db, user_credentials.username, user_credentials.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
    
    access_token = auth.create_access_token(data={"sub": user.username})
    refresh_token = auth.create_refresh_token(data={"sub": user.username})
    
    return schemas.Token(
        access_token=access_token,
        refresh_token=refresh_token
    )


@app.post("/auth/refresh", response_model=schemas.Token)
async def refresh_token(
    token_data: schemas.TokenRefresh,
    db: Session = Depends(get_db)
):
    """
    Refresh access token using refresh token
    """
    payload = auth.verify_token(token_data.refresh_token, "refresh")
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    username = payload.get("sub")
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive"
        )
    
    access_token = auth.create_access_token(data={"sub": user.username})
    refresh_token = auth.create_refresh_token(data={"sub": user.username})
    
    return schemas.Token(
        access_token=access_token,
        refresh_token=refresh_token
    )


@app.get("/auth/me", response_model=schemas.UserResponse)
async def get_current_user_info(
    current_user: models.User = Depends(auth.get_current_active_user)
):
    """
    Get current user information
    """
    return schemas.UserResponse.from_orm(current_user)


@app.post("/auth/change-password", response_model=schemas.MessageResponse)
async def change_password(
    password_data: schemas.PasswordChange,
    current_user: models.User = Depends(auth.get_current_active_user),
    db: Session = Depends(get_db)
):
    """
    Change current user's password
    """
    if not auth.verify_password(password_data.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect"
        )
    
    current_user.password_hash = auth.get_password_hash(password_data.new_password)
    db.commit()
    
    return schemas.MessageResponse(message="Password changed successfully")


# =============================================================================
# PROTECTED USERNAMES MANAGEMENT (Role-based Access)
# =============================================================================

@app.get("/protected", response_model=schemas.ProtectedUsernameListResponse)
async def get_protected_usernames(
    include_details: bool = False,
    current_user: models.User = Depends(auth.require_viewer),
    db: Session = Depends(get_db)
):
    """
    Get all protected usernames
    
    **Requires: Viewer role or higher**
    """
    protected_names = db.query(models.ProtectedUsername).all()
    usernames = [name.username for name in protected_names]
    
    response = schemas.ProtectedUsernameListResponse(
        protected_usernames=usernames,
        total=len(usernames)
    )
    
    if include_details:
        response.details = [schemas.ProtectedUsernameResponse.from_orm(name) for name in protected_names]
    
    return response


@app.post("/protected", response_model=schemas.MessageResponse)
async def add_protected_username(
    request: schemas.ProtectedUsernameCreate,
    current_user: models.User = Depends(auth.require_moderator),
    db: Session = Depends(get_db)
):
    """
    Add a username to the protected list
    
    **Requires: Moderator role or higher**
    """
    username = request.username.lower().strip()
    
    # Check if already exists
    existing = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, 
            detail=f"Username '{username}' is already protected"
        )
    
    # Add to database
    protected_name = models.ProtectedUsername(
        username=username,
        added_by=current_user.username
    )
    db.add(protected_name)
    db.commit()
    
    return schemas.MessageResponse(message=f"Username '{username}' added to protected list")


@app.delete("/protected/{username}", response_model=schemas.MessageResponse)
async def remove_protected_username(
    username: str,
    current_user: models.User = Depends(auth.require_moderator),
    db: Session = Depends(get_db)
):
    """
    Remove a username from the protected list
    
    **Requires: Moderator role or higher**
    """
    username = username.lower().strip()
    
    protected_name = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if not protected_name:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Username '{username}' not found in protected list"
        )
    
    db.delete(protected_name)
    db.commit()
    
    return schemas.MessageResponse(message=f"Username '{username}' removed from protected list")


# =============================================================================
# USER MANAGEMENT (Admin+ Only)
# =============================================================================

@app.get("/users", response_model=schemas.UserListResponse)
async def get_users(
    current_user: models.User = Depends(auth.require_admin),
    db: Session = Depends(get_db)
):
    """
    Get all users
    
    **Requires: Admin role or higher**
    """
    users = db.query(models.User).all()
    user_responses = [schemas.UserResponse.from_orm(user) for user in users]
    
    return schemas.UserListResponse(
        users=user_responses,
        total=len(user_responses)
    )


@app.post("/users", response_model=schemas.UserResponse)
async def create_user(
    user_data: schemas.UserCreate,
    current_user: models.User = Depends(auth.require_admin),
    db: Session = Depends(get_db)
):
    """
    Create a new user
    
    **Requires: Admin role or higher**
    
    Note: Only owners can create admin users
    """
    # Check if username already exists
    existing_user = db.query(models.User).filter(models.User.username == user_data.username).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists"
        )
    
    # Only owners can create admin users
    if user_data.role == models.UserRole.ADMIN and current_user.role != models.UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners can create admin users"
        )
    
    # Only owners can create other owners
    if user_data.role == models.UserRole.OWNER and current_user.role != models.UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners can create other owners"
        )
    
    # Create new user
    new_user = models.User(
        username=user_data.username,
        email=user_data.email,
        password_hash=auth.get_password_hash(user_data.password),
        role=user_data.role,
        created_by=current_user.username
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    return schemas.UserResponse.from_orm(new_user)


@app.put("/users/{user_id}/role", response_model=schemas.MessageResponse)
async def update_user_role(
    user_id: int,
    new_role: models.UserRole,
    current_user: models.User = Depends(auth.require_owner),  # Only owners can change roles
    db: Session = Depends(get_db)
):
    """
    Update a user's role
    
    **Requires: Owner role only**
    """
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Can't change your own role
    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot change your own role"
        )
    
    old_role = user.role
    user.role = new_role
    db.commit()
    
    return schemas.MessageResponse(
        message=f"User '{user.username}' role changed from {old_role.value} to {new_role.value}"
    )


@app.put("/users/{user_id}", response_model=schemas.UserResponse)
async def update_user(
    user_id: int,
    user_update: schemas.UserUpdate,
    current_user: models.User = Depends(auth.require_admin),
    db: Session = Depends(get_db)
):
    """
    Update user information
    
    **Requires: Admin role or higher**
    """
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Update allowed fields
    if user_update.email is not None:
        user.email = user_update.email
    if user_update.is_active is not None:
        user.is_active = user_update.is_active
    if user_update.role is not None and current_user.role == models.UserRole.OWNER:
        user.role = user_update.role
    
    db.commit()
    db.refresh(user)
    
    return schemas.UserResponse.from_orm(user)


@app.delete("/users/{user_id}", response_model=schemas.MessageResponse)
async def delete_user(
    user_id: int,
    current_user: models.User = Depends(auth.require_admin),
    db: Session = Depends(get_db)
):
    """
    Delete a user
    
    **Requires: Admin role or higher**
    """
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Can't delete yourself
    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account"
        )
    
    # Only owners can delete admin users
    if user.role == models.UserRole.ADMIN and current_user.role != models.UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners can delete admin users"
        )
    
    # Cannot delete other owners
    if user.role == models.UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot delete owner accounts"
        )
    
    db.delete(user)
    db.commit()
    
    return schemas.MessageResponse(message=f"User '{user.username}' deleted successfully")


# =============================================================================
# LEGACY ENDPOINTS (Backwards Compatibility)
# =============================================================================

from fastapi.security import HTTPBasic, HTTPBasicCredentials
legacy_security = HTTPBasic()

def verify_legacy_admin(credentials: HTTPBasicCredentials = Depends(legacy_security), db: Session = Depends(get_db)):
    """Legacy admin verification for backwards compatibility"""
    # Try new User table first
    user = db.query(models.User).filter(models.User.username == credentials.username).first()
    if user and user.is_active and auth.verify_password(credentials.password, user.password_hash):
        if user.role in [models.UserRole.ADMIN, models.UserRole.OWNER]:
            return user
    
    # Fallback to legacy AdminUser table
    admin_user = db.query(models.AdminUser).filter(models.AdminUser.username == credentials.username).first()
    if admin_user and admin_user.is_active and auth.verify_password(credentials.password, admin_user.password_hash):
        return admin_user
    
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": "Basic"},
    )


@app.get("/admin/protected")
async def legacy_get_protected_usernames(admin_user = Depends(verify_legacy_admin), db: Session = Depends(get_db)):
    """Legacy endpoint - use /protected instead"""
    protected_names = db.query(models.ProtectedUsername).all()
    return {"protected_usernames": [name.username for name in protected_names]}


@app.post("/admin/protected")
async def legacy_add_protected_username(request: dict, admin_user = Depends(verify_legacy_admin), db: Session = Depends(get_db)):
    """Legacy endpoint - use /protected instead"""
    username = request.get("username", "").lower().strip()
    
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    
    existing = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if existing:
        raise HTTPException(status_code=409, detail="Username already protected")
    
    added_by = admin_user.username if hasattr(admin_user, 'username') else 'legacy_admin'
    protected_name = models.ProtectedUsername(username=username, added_by=added_by)
    db.add(protected_name)
    db.commit()
    
    return {"message": f"Username '{username}' added to protected list"}


@app.delete("/admin/protected/{username}")
async def legacy_remove_protected_username(username: str, admin_user = Depends(verify_legacy_admin), db: Session = Depends(get_db)):
    """Legacy endpoint - use /protected/{username} instead"""
    username = username.lower().strip()
    
    protected_name = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if not protected_name:
        raise HTTPException(status_code=404, detail="Username not found in protected list")
    
    db.delete(protected_name)
    db.commit()
    
    return {"message": f"Username '{username}' removed from protected list"}


@app.get("/admin/users")
async def legacy_get_admin_users(admin_user = Depends(verify_legacy_admin), db: Session = Depends(get_db)):
    """Legacy endpoint - use /users instead"""
    users = db.query(models.User).all()
    legacy_admins = db.query(models.AdminUser).all()
    
    all_usernames = [user.username for user in users] + [admin.username for admin in legacy_admins]
    return {"admin_users": list(set(all_usernames))}


@app.post("/admin/users")
async def legacy_create_admin_user(request: dict, admin_user = Depends(verify_legacy_admin), db: Session = Depends(get_db)):
    """Legacy endpoint - use /users instead"""
    username = request.get("username", "").strip()
    password = request.get("password", "")
    
    if not username or not password:
        raise HTTPException(status_code=400, detail="Username and password are required")
    
    # Check if already exists in new table
    existing_user = db.query(models.User).filter(models.User.username == username).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="User already exists")
    
    # Check if already exists in legacy table
    existing_admin = db.query(models.AdminUser).filter(models.AdminUser.username == username).first()
    if existing_admin:
        raise HTTPException(status_code=409, detail="Admin user already exists")
    
    # Create in new table with admin role
    created_by = admin_user.username if hasattr(admin_user, 'username') else 'legacy_admin'
    new_user = models.User(
        username=username,
        password_hash=auth.get_password_hash(password),
        role=models.UserRole.ADMIN,
        created_by=created_by
    )
    db.add(new_user)
    db.commit()
    
    return {"message": f"Admin user '{username}' created successfully"}


if __name__ == "__main__":
    import uvicorn
    
    # Configuration from environment variables
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    reload = os.getenv("RELOAD", "false").lower() == "true"
    
    uvicorn.run(app, host=host, port=port, reload=reload)


@app.get("/admin/protected")
async def get_protected_usernames(admin_user = Depends(verify_admin), db: Session = Depends(get_db)):
    """Get all protected usernames (admin only)"""
    protected_names = db.query(models.ProtectedUsername).all()
    return {"protected_usernames": [name.username for name in protected_names]}


@app.post("/admin/protected")
async def add_protected_username(request: dict, admin_user = Depends(verify_admin), db: Session = Depends(get_db)):
    """Add a username to the protected list (admin only)"""
    username = request.get("username", "").lower().strip()
    
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    
    # Check if already exists
    existing = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if existing:
        raise HTTPException(status_code=409, detail="Username already protected")
    
    # Add to database
    protected_name = models.ProtectedUsername(username=username)
    db.add(protected_name)
    db.commit()
    
    return {"message": f"Username '{username}' added to protected list"}


@app.delete("/admin/protected/{username}")
async def remove_protected_username(username: str, admin_user = Depends(verify_admin), db: Session = Depends(get_db)):
    """Remove a username from the protected list (admin only)"""
    username = username.lower().strip()
    
    protected_name = db.query(models.ProtectedUsername).filter(
        models.ProtectedUsername.username == username
    ).first()
    
    if not protected_name:
        raise HTTPException(status_code=404, detail="Username not found in protected list")
    
    db.delete(protected_name)
    db.commit()
    
    return {"message": f"Username '{username}' removed from protected list"}


@app.get("/admin/users")
async def get_admin_users(admin_user = Depends(verify_admin), db: Session = Depends(get_db)):
    """Get all admin users (admin only)"""
    admin_users = db.query(models.AdminUser).all()
    return {"admin_users": [user.username for user in admin_users]}


@app.post("/admin/users")
async def create_admin_user(request: dict, admin_user = Depends(verify_admin), db: Session = Depends(get_db)):
    """Create a new admin user (admin only)"""
    username = request.get("username", "").strip()
    password = request.get("password", "")
    
    if not username or not password:
        raise HTTPException(status_code=400, detail="Username and password are required")
    
    # Check if already exists
    existing = db.query(models.AdminUser).filter(
        models.AdminUser.username == username
    ).first()
    
    if existing:
        raise HTTPException(status_code=409, detail="Admin user already exists")
    
    # Hash password and create user
    password_hash = simple_hash_password(password)
    admin = models.AdminUser(username=username, password_hash=password_hash)
    db.add(admin)
    db.commit()
    
    return {"message": f"Admin user '{username}' created successfully"}


if __name__ == "__main__":
    import uvicorn
    
    # Configuration from environment variables
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    reload = os.getenv("RELOAD", "false").lower() == "true"
    
    uvicorn.run(app, host=host, port=port, reload=reload)