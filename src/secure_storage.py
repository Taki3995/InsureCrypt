# guardar/cargar los json con integridad: cada fichero va junto con un hmac-sha256 de lo q tiene dentro
# y los seudonimos de los dnis, pa q en disco no haya ningun dni en claro

import base64
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

HMAC_KEY_SIZE_BYTES = 32  # hmac-sha256 con clave de 256 bits
# etiqueta pa sacar de la clave de integridad una subclave q solo se usa pa los seudonimos de dni (hkdf)
ETIQUETA_SEUDONIMO_DNI = b"InsureCrypt|seudonimo-dni"

# clave de integridad de la sesion, sale de la maestra al arrancar y solo esta en memoria
_clave_integridad: bytes | None = None


class IntegridadError(Exception):
    """ el fichero no pasa el hmac: lo han tocado o esta corrupto """


def establecer_clave_integridad(clave: bytes) -> None:
    """ pone la clave hmac q se usa pa proteger y comprobar los ficheros """
    global _clave_integridad
    if len(clave) != HMAC_KEY_SIZE_BYTES:
        raise ValueError("La clave de integridad debe tener 256 bits.")
    _clave_integridad = clave


def seudonimo_dni(dni: str) -> str:
    """
    seudonimo con el q se guarda un dni en disco: hmac-sha256(subclave, dni) en hex (64 caracteres)
    el mismo dni da siempre lo mismo, asi se puede buscar, pero sin la clave no se puede sacar el dni ni
    probando todos los dnis posibles (son pocos, con un hash normal se sacarian en nada)
    la subclave sale de la clave de integridad con hkdf y una etiqueta propia, pa no usar la misma clave pa 2 cosas
    """
    if _clave_integridad is None:
        raise RuntimeError("Clave de integridad no establecida: no se pueden calcular seudónimos.")
    subclave = HKDFExpand(
        algorithm=hashes.SHA256(), length=HMAC_KEY_SIZE_BYTES, info=ETIQUETA_SEUDONIMO_DNI
    ).derive(_clave_integridad)
    h = hmac.HMAC(subclave, hashes.SHA256())
    h.update(dni.encode("utf-8"))
    return h.finalize().hex()


def _nuevo_hmac(ruta: Path, datos) -> hmac.HMAC:
    """
    prepara el hmac-sha256 de un fichero. mete el nombre del fichero + el contenido serializado siempre igual,
    asi no se puede poner el contenido de un fichero en el sitio del otro
    """
    if _clave_integridad is None:
        raise RuntimeError("Clave de integridad no establecida: no se pueden leer ni escribir datos protegidos.")
    contenido = json.dumps(datos, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    h = hmac.HMAC(_clave_integridad, hashes.SHA256())
    h.update(ruta.name.encode("utf-8") + b"\n" + contenido.encode("utf-8"))
    return h


def guardar_json(ruta: Path, datos) -> None:
    """ guarda los datos con su hmac-sha256 """
    etiqueta = _nuevo_hmac(ruta, datos).finalize()
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump({"datos": datos, "hmac": base64.b64encode(etiqueta).decode("utf-8")}, f, indent=4)


def cargar_json(ruta: Path, valor_inicial):
    """
    carga un fichero comprobando antes su hmac-sha256 (comparacion en tiempo cte)
    si aun no existe devuelve valor_inicial, y si el hmac no cuadra lanza IntegridadError
    """
    if not ruta.exists():
        return valor_inicial

    try:
        envoltorio = json.loads(ruta.read_text(encoding="utf-8"))
        datos = envoltorio["datos"]
        etiqueta = base64.b64decode(envoltorio["hmac"])
    except (ValueError, KeyError, TypeError):
        print(f"[LOG ERROR SEGURIDAD] {ruta.name}: formato no válido o sin HMAC.")
        raise IntegridadError(f"El fichero {ruta.name} no tiene un formato válido o carece de HMAC.")

    try:
        calculo = _nuevo_hmac(ruta, datos)
    except (ValueError, TypeError):
        # contenido q ni se puede serializar pa calcular el hmac (p. ej. unicode roto): cuenta como manipulado,
        # nunca como un error normal q deje seguir a la app
        print(f"[LOG ERROR SEGURIDAD] {ruta.name}: contenido no válido.")
        raise IntegridadError(f"El fichero {ruta.name} no tiene un formato válido o carece de HMAC.")

    try:
        calculo.verify(etiqueta)
    except InvalidSignature:
        print(f"[LOG ERROR SEGURIDAD] {ruta.name}: HMAC-SHA256 INVÁLIDO. Fichero manipulado.")
        raise IntegridadError(f"El fichero {ruta.name} ha sido manipulado (HMAC inválido).")

    print(f"[LOG SEGURIDAD] Integridad de {ruta.name} verificada: HMAC-SHA256 | Clave: 256 bits.")
    return datos
