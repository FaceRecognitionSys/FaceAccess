from fastapi import FastAPI

app = FastAPI(title="FaceAccess")

@app.get("/")
def root():
    return {"status": "ok", "service": "FaceAccess"}