import socket

HOST = "127.0.0.1"
PORTA = 6000

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((HOST, PORTA))

print(f"[OBSERVADOR] aguardando logs em {HOST}:{PORTA}")
while True:
    dado, _ = sock.recvfrom(65536)
    try:
        texto = dado.decode(errors="ignore").strip()
        print(texto)
    except Exception:
        pass
