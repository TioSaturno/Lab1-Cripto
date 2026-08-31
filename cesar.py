import sys

def cifrar_cesar(texto, corrimiento):
    resultado = ""

    for caracter in texto:
        if caracter.isalpha():
            inicio = ord('A') if caracter.isupper() else ord('a')

            nuevo_caracter = chr(
                (ord(caracter) - inicio + corrimiento) % 26 + inicio
            )

            resultado += nuevo_caracter
        else:
            resultado += caracter

    return resultado


# Parámetros recibidos desde el comando
texto = sys.argv[1]
corrimiento = int(sys.argv[2])

print(cifrar_cesar(texto, corrimiento))