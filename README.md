# UserProtect API v2.0

A Python FastAPI application that protects against typosquatting attacks on the Hive blockchain by checking if requested usernames are too similar to protected usernames.

## Features

### 🔐 **Authentication & Authorization**
- **JWT Authentication**: Secure token-based authentication system
- **Role-based Access Control**: Viewer, Moderator, Admin, and Owner roles
- **Password Management**: Users can change their own passwords
- **Rate Limiting**: Protection against abuse and brute force attacks

### 🛡️ **Username Protection**
- **Similarity Detection**: Advanced algorithms to detect typosquatting attempts
- **Hive Integration**: Uses `hive-nectar` library for blockchain username lookups
- **Protected List Management**: Add/remove usernames with proper permissions
- **Audit Trail**: Track who added each protected username

### 🚀 **Production Ready**
- **CORS Support**: Ready for web frontend integration
- **Configurable**: Environment-based configuration
- **Backwards Compatible**: Legacy endpoints still work
- **Scalable**: Multi-worker support for high traffic

## Problem Solved

Hive blockchain has free account creation faucets that are often abused by scammers to create typosquatting accounts. For example:
- Official: `bdhivesteem` (Binance)
- Scammer variants: `bdhivestem`, `bdhivsteem`, etc.

This API helps faucet operators reject usernames that are too similar to legitimate, protected accounts, forcing scammers to pay for account creation instead of abusing free services.

## Installation

1. **Clone the repository:**
   ```bash
   git clone <your-repo-url>
   cd userprotect
   ```

2. **Install dependencies:**
   ```bash
   pip install -e .
   ```

3. **Initialize the database:**
   ```bash
   python3 init_db.py
   ```

   This creates:
   - **Owner**: `admin` / `admin123` (full access)
   - **Moderator**: `moderator` / `moderator123` (can manage protected names) 
   - **Viewer**: `viewer` / `viewer123` (read-only access)
   - Sample protected usernames: `bdhivesteem`, `thecrazygm`, `steemit`, `hiveio`, `blocktrades`
   
   **⚠️ Change all default passwords in production!**

## Running the Application

### Quick Start (Easy Configuration)
```bash
# Default settings (host: 0.0.0.0, port: 8000)
python3 start_api.py

# Custom port (great for multi-service servers!)
python3 start_api.py --port 8080

# Development mode with auto-reload
python3 start_api.py --port 9000 --reload

# Production mode with multiple workers
python3 start_api.py --port 8000 --workers 4

# Custom host and port
python3 start_api.py --host 127.0.0.1 --port 5000
```

### Advanced Configuration with Environment Variables

1. **Copy the example config:**
   ```bash
   cp .env.example .env
   ```

2. **Edit `.env` file:**
   ```bash
   # Server Configuration
   HOST=0.0.0.0
   PORT=8080                    # Change port here!
   RELOAD=false
   
   # Database Configuration  
   DATABASE_URL=sqlite:///./userprotect.db
   
   # Similarity Detection
   SIMILARITY_THRESHOLD=0.75    # Lower = more strict (0.8 = default)
   ```

3. **Start with custom config:**
   ```bash
   python3 start_api.py --config .env
   ```

### Traditional Method
```bash
# Development
uvicorn src.userprotect.main:app --reload --host 0.0.0.0 --port 8000

# Production  
uvicorn src.userprotect.main:app --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:PORT` (default: 8000)

## API Documentation

Once running, visit `http://localhost:8000/docs` for interactive API documentation.

### API Endpoints

#### 🌐 **Public Endpoints** (No Authentication)

**Check Username Similarity:**
```bash
POST /check
Content-Type: application/json

{
    "username": "bdhivestem"
}

Response:
{
    "username": "bdhivestem",
    "allowed": false,
    "message": "Username too similar to protected names"
}
```

**Health Check:**
```bash
GET /health

Response:
{
    "status": "healthy",
    "database": "connected",
    "stats": {
        "protected_usernames": 6,
        "total_users": 3
    }
}
```

#### 🔐 **Authentication Endpoints**

**Login (Get JWT Token):**
```bash
POST /auth/login
Content-Type: application/json

{
    "username": "admin",
    "password": "admin123"
}

Response:
{
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "token_type": "bearer"
}
```

**Get Current User Info:**
```bash
GET /auth/me
Authorization: Bearer YOUR_JWT_TOKEN

Response:
{
    "id": 1,
    "username": "admin",
    "role": "owner",
    "is_active": true
}
```

#### 🛡️ **Protected Names Management** (JWT Required)

**View Protected Names (Viewer+ Role):**
```bash
GET /protected
Authorization: Bearer YOUR_JWT_TOKEN
```

**Add Protected Name (Moderator+ Role):**
```bash
POST /protected
Authorization: Bearer YOUR_JWT_TOKEN
Content-Type: application/json

{
    "username": "newprotectedname"
}
```

**Remove Protected Name (Moderator+ Role):**
```bash
DELETE /protected/unwantedname
Authorization: Bearer YOUR_JWT_TOKEN
```

#### 👥 **User Management** (Admin+ Role)

**List Users:**
```bash
GET /users
Authorization: Bearer YOUR_JWT_TOKEN
```

**Create User:**
```bash
POST /users
Authorization: Bearer YOUR_JWT_TOKEN
Content-Type: application/json

{
    "username": "newuser",
    "password": "securepassword",
    "role": "viewer"
}
```

#### 🔄 **Legacy Endpoints** (Backwards Compatible)

All `/admin/*` endpoints still work with Basic Auth for existing integrations.

## Configuration Options

### Server Settings
| Variable | Default | Description |
|----------|---------|-------------|
| `HOST` | `0.0.0.0` | Host to bind server to |
| `PORT` | `8000` | **Port number (easily changeable!)** |
| `RELOAD` | `false` | Auto-reload for development |

### Database Settings
| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `sqlite:///./userprotect.db` | Database connection string |

### Security Settings  
| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | `your-secret-key-here` | Secret key for security |
| `ADMIN_USERNAME` | `admin` | Default admin username |
| `ADMIN_PASSWORD` | `admin123` | Default admin password |

### Detection Settings
| Variable | Default | Description |
|----------|---------|-------------|
| `SIMILARITY_THRESHOLD` | `0.8` | How strict similarity detection is (0.0-1.0) |
| `ENABLE_HIVE_INTEGRATION` | `true` | Enable Hive blockchain integration |

### API Settings
| Variable | Default | Description |
|----------|---------|-------------|
| `API_TITLE` | `UserProtect API` | API title in documentation |
| `API_DESCRIPTION` | `Protect against...` | API description |
| `API_VERSION` | `1.0.0` | API version |

### 🚀 **Multi-Server Deployment Examples:**

**Server with multiple services:**
```bash
# Web server on port 80/443
# UserProtect API on port 8080  
python3 start_api.py --port 8080

# Or with config file
echo "PORT=8080" > .env
python3 start_api.py --config .env
```

**Different environments:**
```bash
# Development (port 3000, auto-reload)
python3 start_api.py --port 3000 --reload

# Staging (port 8080) 
python3 start_api.py --port 8080

# Production (port 8000, 4 workers)
python3 start_api.py --port 8000 --workers 4
```

### Security Notes

- **Change default admin password immediately in production**
- Use HTTPS in production environments
- Consider implementing JWT tokens for enhanced authentication
- Set strong passwords for all admin users
- Regularly update the protected usernames list

## Similarity Detection

The API uses multiple methods to detect similar usernames:

1. **String Similarity**: Uses difflib for fuzzy string matching
2. **Character Substitution**: Detects common substitutions (0→o, 1→l, @→a, etc.)
3. **Edit Distance**: Checks for missing/extra characters
4. **Hive Integration**: Fetches similar names from Hive blockchain using nectar library

## Integration Example

For a Hive faucet application:

```python
import requests

def is_username_allowed(username: str) -> bool:
    """Check if username is allowed for account creation"""
    response = requests.post("http://localhost:8000/check", 
                           json={"username": username})
    
    if response.status_code == 200:
        return response.json()["allowed"]
    
    return False  # Reject on API error for safety

# Usage in faucet
username = "user_input_username"
if is_username_allowed(username):
    # Proceed with account creation
    create_hive_account(username)
else:
    # Reject the request
    show_error("Username too similar to protected accounts")
```

## Development

### Project Structure
```
userprotect/
├── src/userprotect/
│   ├── __init__.py
│   ├── main.py          # FastAPI application
│   ├── models.py        # Database models
│   ├── database.py      # Database configuration
│   └── hive_checker.py  # Similarity checking logic
├── init_db.py          # Database initialization
├── pyproject.toml      # Project configuration
└── README.md
```

### Running Tests
```bash
pip install -e ".[dev]"
pytest
```

### Code Formatting
```bash
black src/
isort src/
flake8 src/
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

MIT License - see LICENSE file for details

## Support

For issues related to the Hive integration, check the [hive-nectar library documentation](https://github.com/hive-engine/nectar).

For API issues, please create an issue in this repository.