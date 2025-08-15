from fastapi import FastAPI, Depends, HTTPException, status, Body
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import secrets
from typing import List, Dict
from pydantic import BaseModel

app = FastAPI()
security = HTTPBasic()

# Модель для входных данных с признаками
class FeaturesInput(BaseModel):
    features: List[float]
    metadata: Dict[str, str] = None

# Модель для результата обработки признаков
class ProcessingResult(BaseModel):
    original_features: List[float]
    processed_features: List[float]
    statistics: Dict[str, float]
    message: str

def verify_user(credentials: HTTPBasicCredentials = Depends(security)):
    correct_username = secrets.compare_digest(credentials.username, "demo_user")
    correct_password = secrets.compare_digest(credentials.password, "demo_pass")
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

@app.get("/")
def root():
    return {"message": "Hello from a unique FastAPI app!"}

@app.get("/secure")
def secure_area(username: str = Depends(verify_user)):
    return {"message": f"Welcome {username}, this is a protected route."}

@app.post("/process-features", response_model=ProcessingResult)
def process_features(
    data: FeaturesInput,
    username: str = Depends(verify_user)
):
    """
    Обрабатывает входные признаки:
    1. Нормализует признаки (приводит к диапазону 0-1)
    2. Вычисляет базовую статистику
    3. Возвращает обработанные данные
    """
    if not data.features:
        raise HTTPException(status_code=400, detail="Features list cannot be empty")
    
    # Пример обработки признаков - нормализация
    min_val = min(data.features)
    max_val = max(data.features)
    range_val = max_val - min_val if max_val != min_val else 1
    
    normalized_features = [
        (x - min_val) / range_val 
        for x in data.features
    ]
    
    # Вычисление статистики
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
        message=f"Features processed by {username}"
    )

@app.get("/example-features")
def get_example_features():
    """Возвращает пример набора признаков для тестирования"""
    return {
        "features": [1.2, 3.4, 5.6, 7.8, 9.0],
        "metadata": {
            "source": "example",
            "description": "Sample feature vector for testing"
        }
    }