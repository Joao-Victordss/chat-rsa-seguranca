import json
import socket
import datetime

HOST_LOG = "127.0.0.1"
PORTA_LOG = 6000

def agora_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")

def enviar_log(evento: str, dados: dict):
    pacote = {"quando": agora_iso(), "evento": evento, "dados": dados}
    msg = (json.dumps(pacote) + "\n").encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(msg, (HOST_LOG, PORTA_LOG))
    s.close()
