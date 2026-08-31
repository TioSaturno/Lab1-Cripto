#!/usr/bin/env python3

import sys
from scapy.all import rdpcap, ICMP, Raw


def extraer_bits(archivo):
    paquetes = rdpcap(archivo)
    bits = []

    for paquete in paquetes:

        # Solo ICMP Echo Request
        if paquete.haslayer(ICMP):
            icmp = paquete[ICMP]

            if icmp.type != 8:
                continue

            if not paquete.haslayer(Raw):
                continue

            datos = bytes(paquete[Raw].load)

            if len(datos) == 0:
                continue

            # Último byte del campo data
            ultimo_byte = datos[-1]

            bits.append(ultimo_byte)

    return bits


def bits_a_texto(bits):
    texto = ""

    for byte in bits:
        texto += chr(byte)

    return texto


def descifrar_cesar(texto, desplazamiento):
    resultado = ""

    for caracter in texto:

        if 'A' <= caracter <= 'Z':
            resultado += chr(
                (ord(caracter) - ord('A') - desplazamiento) % 26
                + ord('A')
            )

        elif 'a' <= caracter <= 'z':
            resultado += chr(
                (ord(caracter) - ord('a') - desplazamiento) % 26
                + ord('a')
            )

        else:
            resultado += caracter

    return resultado


FRECUENCIAS_PAL = {
    'a': 12.53, 'b': 1.42, 'c': 4.68, 'd': 5.86, 'e': 13.68,
    'f': 0.69, 'g': 1.01, 'h': 0.70, 'i': 6.25, 'j': 0.44,
    'k': 0.01, 'l': 4.97, 'm': 3.15, 'n': 6.71, 'ñ': 0.31,
    'o': 8.68, 'p': 2.51, 'q': 0.88, 'r': 6.87, 's': 7.98,
    't': 4.63, 'u': 3.93, 'v': 0.90, 'w': 0.02, 'x': 0.22,
    'y': 0.90, 'z': 0.52,
}


def puntaje_chi_cuadrado(texto):
    from collections import Counter

    letras = [c.lower() for c in texto if c.isalpha()]

    if len(letras) < 3:
        return float("inf")

    conteo = Counter(letras)
    total = 0.0

    for letra, frecuencia in FRECUENCIAS_PAL.items():
        esperado = frecuencia / 100 * len(letras)
        observado = conteo.get(letra, 0)
        if esperado > 0:
            total += (observado - esperado) ** 2 / esperado

    return total


def fuerza_bruta(texto):
    verde = "\033[92m"
    amarillo = "\033[93m"
    normal = "\033[0m"

    print("\nPosibles mensajes:\n")
    print("-" * 60)

    resultados = []

    for desplazamiento in range(26):
        resultado = descifrar_cesar(texto, desplazamiento)
        puntaje = puntaje_chi_cuadrado(resultado)
        resultados.append((puntaje, desplazamiento, resultado))

    mejor_puntaje, mejor_salto, _ = min(resultados)

    tamano = max(1, round(len(texto) * 0.10))
    elegidos = [
        (d, r)
        for p, d, r in resultados
        if p <= mejor_puntaje + tamano
    ]

    for p, d, r in resultados:
        if d in {d2 for d2, _ in elegidos}:
            print(
                f"{verde}>>> ENCONTRADO - Salto {d:2d}: {r}{normal}"
            )
        else:
            print(
                f"Salto {d:2d}: {r}"
            )

    print(f"{amarillo}[Verde: mensaje descifrado]{normal}")
    print(f"{amarillo}[Mejor salto: {mejor_salto}]{normal}")
    print("-" * 60)


def main():

    if len(sys.argv) != 2:
        print(f"Uso: {sys.argv[0]} captura.pcap")
        sys.exit(1)

    archivo = sys.argv[1]

    bits = extraer_bits(archivo)

    if len(bits) == 0:
        print("No se encontraron paquetes ICMP con datos.")
        sys.exit(1)

    texto = bits_a_texto(bits)

    print(f"Caracteres extraídos: {len(bits)}")
    print("\nTexto cifrado:")
    print(repr(texto))

    fuerza_bruta(texto)


if __name__ == "__main__":
    main()
