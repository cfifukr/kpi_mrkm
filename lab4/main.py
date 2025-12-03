from fastapi import FastAPI
from contextlib import asynccontextmanager
import uvicorn

from models.sign_models import SignRequest, SignResponse
from models.verify_models import VerifyRequest, VerifyResponse
from crypto.utils import decode_input
from crypto.key_manager import KeyManager
from crypto.sighner import Signer


@asynccontextmanager
async def lifespan(app: FastAPI):
    KeyManager.ensure_keys()
    yield


app = FastAPI(title="EDS Web Service (Modular)", lifespan=lifespan)


@app.post("/sign", response_model=SignResponse)
def sign(req: SignRequest):
    message = decode_input(req.data, req.encoding)
    signature = Signer.sign_data(message)
    return SignResponse(signature=signature)


@app.post("/verify", response_model=VerifyResponse)
def verify(req: VerifyRequest):
    message = decode_input(req.data, req.encoding)
    valid = Signer.verify_signature(message, req.signature)
    return VerifyResponse(valid=valid)



if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False, 
    )
