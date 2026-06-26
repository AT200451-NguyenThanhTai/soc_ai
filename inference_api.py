import json
import pickle
import time
import asyncio
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime
from functools import lru_cache
from threading import Thread
import queue

import numpy as np
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field

# ==================== CONFIG ====================
MODEL_PATH = Path("/home/tai/soc_ai/soc_models")
AI_LOG_FILE = "/var/log/soc_ai/ai_alert.log"

# ==================== ASYNC LOGGING QUEUE ====================
log_queue = queue.Queue(maxsize=5000)

def async_log_writer():
    """Luồng riêng để ghi log không làm chậm API"""
    while True:
        try:
            log_data = log_queue.get(timeout=1)
            if log_data is None:
                break
            try:
                with open(AI_LOG_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(log_data) + "\n")
            except Exception as e:
                print(f"[!] Error writing log: {e}")
        except queue.Empty:
            continue

# Khởi động luồng ghi log
log_thread = Thread(target=async_log_writer, daemon=True)
log_thread.start()

# ==================== FASTAPI APP ====================
app = FastAPI(
    title="SOC AI IDS API (OPTIMIZED)",
    description="Optimized AI inference API for SOC mini",
    version="2.0.0"
)

models = {}
scaler = None
label_encoder = None
feature_names = None

# ==================== MODELS ====================
class NetworkFlow(BaseModel):
    features: List[float] = Field(...)
    model_name: Optional[str] = "random_forest"


class PredictionResponse(BaseModel):
    prediction: str
    confidence: float
    probabilities: Dict[str, float]
    model_used: str
    inference_time_ms: float
    timestamp: str
    from_cache: bool = False


# ==================== CACHING ====================
@lru_cache(maxsize=10000)
def cached_predict(features_tuple, model_name="random_forest"):
    """Cache dự đoán cho các feature vector giống nhau"""
    features = np.array(list(features_tuple)).reshape(1, -1)
    
    if scaler:
        features = scaler.transform(features)
    
    model = models[model_name]
    pred = model.predict(features)[0]
    proba = model.predict_proba(features)[0]
    
    prediction = label_encoder.inverse_transform([pred])[0]
    
    probabilities = {}
    for cls, p in zip(model.classes_, proba):
        label = label_encoder.inverse_transform([cls])[0]
        probabilities[str(label)] = float(p)
    
    confidence = float(probabilities[str(prediction)])
    
    return prediction, confidence, probabilities


def write_ai_log_async(prediction, confidence, model_name, probabilities):
    """Ghi log vào queue thay vì ghi trực tiếp"""
    prediction = str(prediction)

    risk_map = {
        "SYN_FLOOD": ("HIGH", "T1498"),
        "PORT_SCAN": ("MEDIUM", "T1046"),
        "BRUTE_FORCE": ("HIGH", "T1110"),
    }
    
    risk, mitre = risk_map.get(prediction, ("LOW", "N/A"))
    
    if prediction == "SYN_FLOOD":
        recommendation = "Investigate possible SYN Flood / DoS traffic and consider blocking suspicious source IP."
    elif prediction == "PORT_SCAN":
        recommendation = "Investigate possible port scanning activity and review exposed services."
    elif prediction == "BRUTE_FORCE":
        recommendation = "Investigate failed authentication attempts and source IP."
    elif prediction in ["NORMAL", "BENIGN"]:
        recommendation = "Continue monitoring."
    else:
        recommendation = "Investigate suspicious activity."

    ai_log = {
        "source": "SOC_AI",
        "attack_type": prediction,
        "prediction": prediction,
        "confidence": round(float(confidence), 4),
        "model": model_name,
        "risk": risk,
        "mitre": mitre,
        "recommendation": recommendation,
        "message": f"AI detected {prediction} with confidence {round(float(confidence), 4)}",
        "probabilities": probabilities,
        "timestamp": datetime.now().isoformat()
    }

    # Thêm vào queue thay vì ghi trực tiếp
    try:
        log_queue.put_nowait(ai_log)
    except queue.Full:
        print("[!] Log queue full, dropping log entry")


def load_models():
    global models, scaler, label_encoder, feature_names

    print("[+] Loading models...")

    artifacts = {
        "random_forest": MODEL_PATH / "random_forest_soc.pkl",
        "scaler": MODEL_PATH / "scaler_soc.pkl",
        "label_encoder": MODEL_PATH / "label_encoder_soc.pkl",
        "feature_names": MODEL_PATH / "feature_names_soc.pkl"
    }

    for name, path in artifacts.items():
        if not path.exists():
            print(f"[!] Missing: {path}")
            continue

        with open(path, "rb") as f:
            obj = pickle.load(f)

        if name == "random_forest":
            models[name] = obj
            print(f"[+] Loaded model: {name}")
        elif name == "scaler":
            scaler = obj
            print("[+] Loaded scaler")
        elif name == "label_encoder":
            label_encoder = obj
            print(f"[+] Loaded label encoder: {label_encoder.classes_}")
        elif name == "feature_names":
            feature_names = obj
            print(f"[+] Loaded feature names: {len(feature_names)}")

    if not models:
        raise RuntimeError("No models loaded")

    print("[+] Models ready:", list(models.keys()))


@app.on_event("startup")
async def startup_event():
    load_models()


@app.get("/")
async def root():
    return {
        "service": "SOC AI IDS API (OPTIMIZED)",
        "status": "running",
        "models": list(models.keys()),
        "cache_info": f"Cache size: {cached_predict.cache_info()}"
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "models_loaded": len(models),
        "available_models": list(models.keys()),
        "feature_count": len(feature_names) if feature_names else 0,
        "log_queue_size": log_queue.qsize()
    }


@app.get("/cache/stats")
async def cache_stats():
    """Xem thống kê cache"""
    info = cached_predict.cache_info()
    return {
        "hits": info.hits,
        "misses": info.misses,
        "size": info.currsize,
        "maxsize": info.maxsize,
        "hit_rate": info.hits / (info.hits + info.misses) if (info.hits + info.misses) > 0 else 0
    }


@app.get("/cache/clear")
async def cache_clear():
    """Xóa cache"""
    cached_predict.cache_clear()
    return {"status": "cache cleared"}


@app.post("/predict", response_model=PredictionResponse)
async def predict(flow: NetworkFlow, background_tasks: BackgroundTasks):
    start = time.time()

    model_name = flow.model_name.lower()

    if model_name not in models:
        raise HTTPException(
            status_code=400,
            detail=f"Model {model_name} not found. Available: {list(models.keys())}"
        )

    if feature_names and len(flow.features) != len(feature_names):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(feature_names)} features, got {len(flow.features)}"
        )

    # Chuyển đổi thành tuple để có thể cache
    features_tuple = tuple(flow.features)
    from_cache = False
    
    try:
        # Thử lấy từ cache
        prediction, confidence, probabilities = cached_predict(features_tuple, model_name)
        from_cache = True
    except:
        # Nếu cache miss, tính toán bình thường
        X = np.array(flow.features).reshape(1, -1)

        if scaler:
            X = scaler.transform(X)

        model = models[model_name]

        pred = model.predict(X)[0]
        proba = model.predict_proba(X)[0]

        prediction = label_encoder.inverse_transform([pred])[0]

        probabilities = {}
        for cls, p in zip(model.classes_, proba):
            label = label_encoder.inverse_transform([cls])[0]
            probabilities[str(label)] = float(p)

        confidence = float(probabilities[str(prediction)])

    inference_time = (time.time() - start) * 1000

    # Ghi log bất đồng bộ (không chặn response)
    background_tasks.add_task(
        write_ai_log_async,
        prediction,
        confidence,
        model_name,
        probabilities
    )

    return PredictionResponse(
        prediction=str(prediction),
        confidence=round(confidence, 4),
        probabilities=probabilities,
        model_used=model_name,
        inference_time_ms=round(inference_time, 4),
        timestamp=datetime.now().isoformat(),
        from_cache=from_cache
    )


@app.post("/predict/batch")
async def predict_batch(flows: List[NetworkFlow], background_tasks: BackgroundTasks):
    """Batch prediction cho nhiều sự kiện cùng lúc (tối ưu hóa)"""
    results = []
    
    for flow in flows:
        try:
            result = await predict(flow, background_tasks)
            results.append(result.dict())
        except Exception as e:
            results.append({"error": str(e)})
    
    return {"predictions": results, "count": len(results)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, workers=4)
