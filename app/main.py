from fastapi import FastAPI, Depends, HTTPException, status, Body
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import List, Dict, Optional
from datetime import datetime, timedelta
import secrets
from jose import JWTError, jwt
from passlib.context import CryptContext

# Конфигурация приложения
SECRET_KEY = secrets.token_hex(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Модели данных
class User(BaseModel):
    username: str
    password: str
    roles: List[str] = ["user"]

class FeaturesInput(BaseModel):
    features: List[float]
    metadata: Dict[str, str] = None

class ProcessingResult(BaseModel):
    original_features: List[float]
    processed_features: List[float]
    statistics: Dict[str, float]
    message: str

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None
    roles: List[str] = []

# База данных пользователей (в реальном приложении заменить на БД)
fake_users_db = {
    "user1": {
        "username": "user1",
        "password": "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",  # "password1"
        "roles": ["user"]
    },
    "admin": {
        "username": "admin",
        "password": "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",  # "password1"
        "roles": ["admin", "user"]
    }
}

# Настройки безопасности
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

app = FastAPI()

# Вспомогательные функции
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def get_user(db, username: str):
    if username in db:
        return User(**db[username])

def authenticate_user(fake_db, username: str, password: str):
    user = get_user(fake_db, username)
    if not user:
        return False
    if not verify_password(password, user.password):
        return False
    return user

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username, roles=payload.get("roles", []))
    except JWTError:
        raise credentials_exception
    
    user = get_user(fake_users_db, username=token_data.username)
    if user is None:
        raise credentials_exception
    return user

async def check_permissions(user: User = Depends(get_current_user), required_roles: List[str] = []):
    if not any(role in user.roles for role in required_roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions",
        )

# Эндпоинты аутентификации
@app.post("/token", response_model=Token)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = authenticate_user(fake_users_db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "roles": user.roles}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

# Эндпоинты приложения
@app.get("/")
async def root():
    return {"message": "Hello from JWT-protected FastAPI app!"}

@app.get("/secure")
async def secure_area(current_user: User = Depends(get_current_user)):
    return {"message": f"Welcome {current_user.username}, this is a protected route."}

@app.post("/process-features", response_model=ProcessingResult)
async def process_features(
    data: FeaturesInput,
    current_user: User = Depends(get_current_user)
):
    """Обрабатывает признаки (доступно всем аутентифицированным пользователям)"""
    if not data.features:
        raise HTTPException(status_code=400, detail="Features list cannot be empty")
    
    min_val = min(data.features)
    max_val = max(data.features)
    range_val = max_val - min_val if max_val != min_val else 1
    
    normalized_features = [(x - min_val) / range_val for x in data.features]
    
    stats = {
        "min": min_val,
        "max": max_val,
        "mean": sum(data.features) / len(data.features),
        "count": len(data.features)
    }
    
    return ProcessingResult(
        original_features=data.features,
        processed_features=normalized_features,
        statistics=stats,
        message=f"Features processed by {current_user.username}"
    )

@app.get("/admin-only")
async def admin_area(
    current_user: User = Depends(get_current_user)
):
    """Только для администраторов"""
    await check_permissions(current_user, ["admin"])
    return {"message": f"Welcome admin {current_user.username}"}

@app.get("/users/me")
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

# Инициализация тестовых пользователей
def initialize_test_users():
    fake_users_db["user1"]["password"] = get_password_hash("password1")
    fake_users_db["admin"]["password"] = get_password_hash("password1")

initialize_test_users()