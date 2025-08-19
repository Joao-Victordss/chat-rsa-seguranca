import math
import secrets
import hashlib

def teste_primalidade(numero: int, total_rodadas: int = 16) -> bool:
    if numero < 2:
        return False
    if numero in (2, 3):
        return True
    if numero % 2 == 0:
        return False
    expoente_impar = numero - 1
    fator_dois = 0
    while expoente_impar % 2 == 0:
        expoente_impar //= 2
        fator_dois += 1
    for _ in range(total_rodadas):
        base_aleatoria = secrets.randbelow(numero - 3) + 2
        potencia_modular = pow(base_aleatoria, expoente_impar, numero)
        if potencia_modular == 1 or potencia_modular == numero - 1:
            continue
        composto = True
        for __ in range(fator_dois - 1):
            potencia_modular = pow(potencia_modular, 2, numero)
            if potencia_modular == numero - 1:
                composto = False
                break
        if composto:
            return False
    return True

def gerar_primo(qtd_bits: int) -> int:
    while True:
        candidato_primo = secrets.randbits(qtd_bits) | (1 << (qtd_bits - 1)) | 1
        if teste_primalidade(candidato_primo):
            return candidato_primo

def inverso_modular(numero: int, modulo: int) -> int:
    numero = numero % modulo
    coef_atual, coef_prox = 0, 1
    resto_atual, resto_prox = modulo, numero
    while resto_prox != 0:
        quociente = resto_atual // resto_prox
        coef_atual, coef_prox = coef_prox, coef_atual - quociente * coef_prox
        resto_atual, resto_prox = resto_prox, resto_atual - quociente * resto_prox
    if resto_atual != 1:
        raise ValueError("Sem inverso modular")
    if coef_atual < 0:
        coef_atual += modulo
    return coef_atual

def gerar_par_chaves(qtd_bits: int = 512):
    metade_bits = qtd_bits // 2
    primo_p = gerar_primo(metade_bits)
    primo_q = gerar_primo(metade_bits)
    while primo_q == primo_p:
        primo_q = gerar_primo(metade_bits)
    modulo_n = primo_p * primo_q
    totiente_phi = (primo_p - 1) * (primo_q - 1)
    expoente_publico = 65537
    if math.gcd(expoente_publico, totiente_phi) != 1:
        expoente_publico = 3
        while expoente_publico < totiente_phi and math.gcd(expoente_publico, totiente_phi) != 1:
            expoente_publico += 2
    expoente_privado = inverso_modular(expoente_publico, totiente_phi)
    return (modulo_n, expoente_publico), (modulo_n, expoente_privado)

def cifrar_texto(texto_plano: str, chave_publica: tuple[int, int]) -> list[int]:
    modulo_n, expoente_publico = chave_publica
    dados_bytes = texto_plano.encode("utf-8")
    tamanho_bloco_bytes = (modulo_n.bit_length() - 1) // 8
    blocos_cifrados = []
    for inicio in range(0, len(dados_bytes), tamanho_bloco_bytes):
        bloco_bytes = dados_bytes[inicio:inicio + tamanho_bloco_bytes]
        mensagem_inteiro = int.from_bytes(bloco_bytes, "big")
        cifra_inteiro = pow(mensagem_inteiro, expoente_publico, modulo_n)
        blocos_cifrados.append(cifra_inteiro)
    return blocos_cifrados

def decifrar_texto(blocos_cifrados: list[int], chave_privada: tuple[int, int]) -> str:
    modulo_n, expoente_privado = chave_privada
    tamanho_bloco_bytes = (modulo_n.bit_length() - 1) // 8
    partes_decifradas = []
    for cifra_inteiro in blocos_cifrados:
        mensagem_inteiro = pow(cifra_inteiro, expoente_privado, modulo_n)
        bloco_bytes = mensagem_inteiro.to_bytes(tamanho_bloco_bytes, "big").lstrip(b"\x00")
        partes_decifradas.append(bloco_bytes)
    return b"".join(partes_decifradas).decode("utf-8", errors="strict")

def calcular_hash(texto_plano: str) -> str:
    digestor = hashlib.sha256()
    digestor.update(texto_plano.encode("utf-8"))
    return digestor.hexdigest()

def blocos_para_bytes(blocos_cifrados: list[int], modulo_n: int) -> bytes:
    tamanho_bloco_bytes = (modulo_n.bit_length() + 7) // 8
    partes = [valor.to_bytes(tamanho_bloco_bytes, "big") for valor in blocos_cifrados]
    return b"".join(partes)
