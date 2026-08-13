"""
cia_api.py
==========

A minimal FastAPI service that demonstrates the CIA triad through 3 sets
of endpoints — one per principle. Open /docs after running it and you get
an interactive page where you can call each endpoint and see the concept
in action.

    C - Confidentiality : /confidentiality/*  -> encrypt/decrypt data
    I - Integrity        : /integrity/*        -> sign/verify data
    A - Availability      : /availability/*     -> simulated redundant nodes

Run it:
    pip install fastapi "uvicorn[standard]" cryptography
    uvicorn cia_api:app --reload

Then open:
    http://127.0.0.1:8000/docs
"""

import hashlib
import hmac
import os
import random
import sqlite3
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from cryptography.fernet import Fernet, InvalidToken
from fastapi.responses import FileResponse

app = FastAPI(
    title="CIA Triad Demo API",
    description="A tiny API that demonstrates Confidentiality, Integrity and Availability.",
    version="1.0.0",
)
# ===========================================================================
# INTERFAZ WEB DEL CHAT
# ===========================================================================

app.mount(
    "/static",
    StaticFiles(directory="static"),
    name="static"
)

# ---------------------------------------------------------------------------
# Server-side secrets (in a real system these live in a secret manager / KMS,
# never in code — here they're just in-memory for the demo).
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# CLAVES PERSISTENTES
# ---------------------------------------------------------------------------
# Las claves se guardan en archivos para que no cambien al reiniciar
# la aplicación. Esto permite descifrar y verificar mensajes antiguos.

BASE_DIR = Path(__file__).resolve().parent

ENCRYPTION_KEY_FILE = BASE_DIR / "encryption.key"
SIGNING_KEY_FILE = BASE_DIR / "signing.key"


# Crear o cargar la clave de cifrado
if ENCRYPTION_KEY_FILE.exists():
    ENCRYPTION_KEY = ENCRYPTION_KEY_FILE.read_bytes()
else:
    ENCRYPTION_KEY = Fernet.generate_key()
    ENCRYPTION_KEY_FILE.write_bytes(ENCRYPTION_KEY)


_cipher = Fernet(ENCRYPTION_KEY)


# Crear o cargar la clave de firma
if SIGNING_KEY_FILE.exists():
    SIGNING_KEY = SIGNING_KEY_FILE.read_bytes()
else:
    SIGNING_KEY = os.urandom(32)
    SIGNING_KEY_FILE.write_bytes(SIGNING_KEY)

# Simulated redundant backend nodes for the Availability demo.
NODES = ["server-1", "server-2", "server-3"]
NODE_RELIABILITY = 0.55  # probability that a given node is UP on a given check


# ===========================================================================
# C — CONFIDENTIALITY  (only holders of the key can read the data)
# ===========================================================================
class EncryptRequest(BaseModel):
    message: str


class EncryptResponse(BaseModel):
    ciphertext: str


class DecryptRequest(BaseModel):
    ciphertext: str


class DecryptResponse(BaseModel):
    plaintext: str


@app.post("/confidentiality/encrypt", response_model=EncryptResponse, tags=["Confidentiality"])
def encrypt(payload: EncryptRequest):
    """Encrypts a message. Without the server's key, the result is unreadable."""
    token = _cipher.encrypt(payload.message.encode())
    return EncryptResponse(ciphertext=token.decode())


@app.post("/confidentiality/decrypt", response_model=DecryptResponse, tags=["Confidentiality"])
def decrypt(payload: DecryptRequest):
    """Decrypts a message using the server's key. Invalid/foreign ciphertext is rejected."""
    try:
        plaintext = _cipher.decrypt(payload.ciphertext.encode())
    except InvalidToken:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid ciphertext or wrong key — access denied.",
        )
    return DecryptResponse(plaintext=plaintext.decode())


# ===========================================================================
# I — INTEGRITY  (data is accurate and hasn't been tampered with)
# ===========================================================================
class SignRequest(BaseModel):
    message: str


class SignResponse(BaseModel):
    message: str
    signature: str


class VerifyRequest(BaseModel):
    message: str
    signature: str


class VerifyResponse(BaseModel):
    valid: bool


def _sign(message: str) -> str:
    return hmac.new(SIGNING_KEY, message.encode(), hashlib.sha256).hexdigest()


@app.post("/integrity/sign", response_model=SignResponse, tags=["Integrity"])
def sign(payload: SignRequest):
    """Signs a message with HMAC-SHA256 so any later tampering can be detected."""
    return SignResponse(message=payload.message, signature=_sign(payload.message))


@app.post("/integrity/verify", response_model=VerifyResponse, tags=["Integrity"])
def verify(payload: VerifyRequest):
    """Verifies whether a (message, signature) pair is untampered.

    Try it two ways:
    1. Use the exact message + signature from /integrity/sign  -> valid: true
    2. Change even one character of the message                -> valid: false
    """
    expected = _sign(payload.message)
    is_valid = hmac.compare_digest(expected, payload.signature)
    return VerifyResponse(valid=is_valid)


# ===========================================================================
# A — AVAILABILITY  (the service stays reachable even if parts fail)
# ===========================================================================
class NodeStatus(BaseModel):
    name: str
    status: str


class StatusResponse(BaseModel):
    nodes: list[NodeStatus]


class RequestResponse(BaseModel):
    served_by: str


@app.get("/availability/status", response_model=StatusResponse, tags=["Availability"])
def availability_status():
    """Shows a fresh up/down check for every redundant node."""
    nodes = [
        NodeStatus(name=n, status="UP" if random.random() < NODE_RELIABILITY else "DOWN")
        for n in NODES
    ]
    return StatusResponse(nodes=nodes)


@app.get("/availability/request", response_model=RequestResponse, tags=["Availability"])
def availability_request():
    """Simulates an incoming request with automatic failover across nodes.

    Each node has a chance of being down. The request is routed to the first
    node that responds. If every node is down, the service returns 503 —
    call this endpoint a few times to see both outcomes.
    """
    for node in NODES:  # try nodes in order — this is the failover sequence
        if random.random() < NODE_RELIABILITY:
            return RequestResponse(served_by=node)
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="All redundant nodes are down — service unavailable.",
    )


# ===========================================================================
# Root
# ===========================================================================
@app.get("/", tags=["Root"])
def root():
    return {
        "message": "CIA Triad Demo API — open /docs to try each endpoint interactively.",
        "principles": {
            "confidentiality": "/confidentiality/encrypt, /confidentiality/decrypt",
            "integrity": "/integrity/sign, /integrity/verify",
            "availability": "/availability/status, /availability/request",
        },
    }
# ===========================================================================
# PÁGINA PRINCIPAL DEL CHAT
# ===========================================================================

@app.get("/chat", tags=["Chat"])
def chat_page():
    return FileResponse("static/index.html")

# ===========================================================================
# CHAT SEGURO - BASE DE DATOS
# ===========================================================================

DATABASE = "chat.db"


def init_database():
    """Crea la base de datos y la tabla de mensajes si no existen."""

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            encrypted_message TEXT NOT NULL,
            signature TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            verified INTEGER DEFAULT 0
        )
    """)

    connection.commit()
    connection.close()


# Inicializar la base de datos al arrancar la aplicación
init_database()

# ===========================================================================
# CHAT SEGURO - ENVÍO DE MENSAJES
# ===========================================================================

class ChatMessageRequest(BaseModel):
    sender: str
    receiver: str
    message: str

@app.post("/chat/send", tags=["Chat"])
def send_message(payload: ChatMessageRequest):
    """
    Recibe un mensaje, lo cifra, lo firma y lo guarda
    en la base de datos SQLite.
    """

    # =========================================================
    # 1. CIFRAR EL MENSAJE
    # =========================================================
    encrypted = encrypt(
        EncryptRequest(message=payload.message)
    )

    # =========================================================
    # 2. FIRMAR EL MENSAJE ORIGINAL
    # =========================================================
    signed = sign(
        SignRequest(message=payload.message)
    )

    # =========================================================
    # 3. GUARDAR EL MENSAJE EN LA BASE DE DATOS
    # =========================================================
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    timestamp = datetime.now().isoformat()

    cursor.execute("""
        INSERT INTO messages
        (sender, receiver, encrypted_message, signature, timestamp, verified)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        payload.sender,
        payload.receiver,
        encrypted.ciphertext,
        signed.signature,
        timestamp,
        0
    ))

    connection.commit()

    message_id = cursor.lastrowid

    connection.close()

    return {
        "message": "Mensaje enviado correctamente",
        "id": message_id,
        "sender": payload.sender,
        "receiver": payload.receiver,
        "timestamp": timestamp
    }

# ===========================================================================
# CHAT SEGURO - CONSULTAR MENSAJES
# ===========================================================================

@app.get("/chat/messages", tags=["Chat"])
def get_messages():
    """
    Lee los mensajes desde SQLite y los descifra.

    IMPORTANTE:
    Este endpoint NO verifica la firma.
    La firma se envía al cliente para que el navegador
    llame posteriormente a /integrity/verify.

    De esta forma el mensaje puede mostrarse primero como
    "No verificado" y después cambiar a "Mensaje verificado".
    """

    # =========================================================
    # 1. LEER LOS MENSAJES DESDE LA BASE DE DATOS
    # =========================================================

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            sender,
            receiver,
            encrypted_message,
            signature,
            timestamp
        FROM messages
        ORDER BY id ASC
    """)

    rows = cursor.fetchall()

    connection.close()

    messages = []

    # =========================================================
    # 2. PROCESAR CADA MENSAJE
    # =========================================================

    for row in rows:

        # =====================================================
        # 3. DESCIFRAR EL MENSAJE
        # =====================================================

        decrypted = decrypt(
            DecryptRequest(
                ciphertext=row["encrypted_message"]
            )
        )

        plaintext = decrypted.plaintext

        # =====================================================
        # 4. PREPARAR EL MENSAJE PARA EL CLIENTE
        # =====================================================
        #
        # El mensaje se envía inicialmente como:
        #
        # "No verificado"
        #
        # También enviamos la firma para que el navegador
        # pueda llamar a /integrity/verify.
        # =====================================================

        messages.append({
            "id": row["id"],
            "sender": row["sender"],
            "receiver": row["receiver"],
            "message": plaintext,
            "signature": row["signature"],
            "timestamp": row["timestamp"],
            "verification": "No verificado"
        })

    # =========================================================
    # 5. DEVOLVER LOS MENSAJES AL CLIENTE
    # =========================================================

    return {
        "messages": messages
    }