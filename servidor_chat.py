import socket
import threading
import json
from nucleo.criptografia import gerar_par_chaves, cifrar_texto, decifrar_texto, calcular_hash, blocos_para_bytes
from nucleo.registro import enviar_log

HOST = "127.0.0.1"
PORTA = 5000

chave_publica_local, chave_privada_local = gerar_par_chaves(512)
chave_publica_remota = None
ultima_mensagem = None

def enviar_json(con, obj):
    con.send((json.dumps(obj) + "\n").encode())

def ouvir(con):
    global chave_publica_remota, ultima_mensagem
    f = con.makefile("r")
    for linha in f:
        pacote = json.loads(linha)
        if pacote.get("tipo") == "chave":
            chave_publica_remota = tuple(pacote["valor"])
            enviar_log("recebeu_chave", {"origem": "cliente", "n": chave_publica_remota[0]})
        elif pacote.get("tipo") == "mensagem":
            cifrada = pacote["valor"]["dados"]
            resumo = pacote["valor"]["hash"]
            texto = decifrar_texto(cifrada, chave_privada_local)
            ultima_mensagem = texto
            valido = calcular_hash(texto) == resumo
            enviar_log("recebeu_mensagem", {"de": "cliente", "ok_hash": valido})
            if valido:
                print(f"[CLIENTE] {texto}")
            else:
                print(f"[CLIENTE] {texto} [hash_inconsistente]")

def enviar_mensagem(con, texto: str):
    if chave_publica_remota is None:
        print("[ERRO] chave pública remota ausente")
        return
    cifrada = cifrar_texto(texto, chave_publica_remota)
    n, _ = chave_publica_remota
    cifrada_bytes = blocos_para_bytes(cifrada, n)
    pacote = {"tipo": "mensagem", "valor": {"dados": cifrada, "hash": calcular_hash(texto)}}
    enviar_json(con, pacote)
    enviar_log("envio", {"para": "cliente", "texto_original": texto, "bytes": len(cifrada_bytes)})

def enviar_chave(con):
    enviar_json(con, {"tipo": "chave", "valor": list(chave_publica_local)})
    enviar_log("envio_chave", {"para": "cliente", "n": chave_publica_local[0]})

def menu(con):
    while True:
        print("\n=== SERVIDOR ===")
        print("1) Gerar novas chaves")
        print("2) Enviar mensagem")
        print("3) Mostrar última mensagem recebida")
        print("4) Demonstração local")
        print("0) Sair")
        op = input("> ").strip()
        if op == "1":
            global chave_publica_local, chave_privada_local
            chave_publica_local, chave_privada_local = gerar_par_chaves(512)
            print("[OK] novas chaves geradas")
            enviar_chave(con)
        elif op == "2":
            texto = input("Mensagem: ")
            enviar_mensagem(con, texto)
        elif op == "3":
            if ultima_mensagem is None:
                print("[INFO] sem mensagens")
            else:
                print("[INFO]", ultima_mensagem)
        elif op == "4":
            pub, priv = gerar_par_chaves(512)
            msg = input("Mensagem demo: ")
            ct = cifrar_texto(msg, pub)
            n, _ = pub
            ct_bytes = blocos_para_bytes(ct, n)
            pt = decifrar_texto(ct, priv)
            print("Chaves geradas")
            print("Texto original:", msg)
            print("Texto encriptado (bytes):", ct_bytes)
            print("Texto decriptado:", pt)
            enviar_log("demo_local", {"bytes": len(ct_bytes)})
        elif op == "0":
            break
        else:
            print("[INFO] opção inválida")

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORTA))
    s.listen(1)
    print(f"[SERVIDOR] aguardando em {HOST}:{PORTA}")
    con, addr = s.accept()
    print(f"[SERVIDOR] conectado com {addr}")
    enviar_chave(con)
    threading.Thread(target=ouvir, args=(con,), daemon=True).start()
    menu(con)
