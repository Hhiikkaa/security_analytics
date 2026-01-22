import csv
import re
from pathlib import Path

DATA_FILE = Path("data/raw/security_4625_message.csv")

BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_DIR = BASE_DIR / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def extraer_datos(message: str) -> dict:
    datos = {
        "usuario_fallido": None,
        "tipo_logon": None,
        "estado": None,
        "subestado": None,
        "ip_origen": None,
    }

    patrones = {
        "usuario": r"Cuenta con error de inicio de sesión:.*?Nombre de cuenta:\s+([^\r\n]+)",
        "logon": r"Tipo de inicio de sesión:\s+(\d+)",
        "estado": r"Estado:\s+(0x[0-9A-Fa-f]+)",
        "subestado": r"Subestado:\s+(0x[0-9A-Fa-f]+)",
        "ip": r"Dirección de red de origen:\s+([^\r\n]+)",
    }

    for clave, patron in patrones.items():
        m = re.search(patron, message, re.S)
        if m:
            datos_key = {
                "usuario": "usuario_fallido",
                "logon": "tipo_logon",
                "estado": "estado",
                "subestado": "subestado",
                "ip": "ip_origen",
            }[clave]
            datos[datos_key] = m.group(1).strip()

    return datos


def clasificar_evento(e: dict) -> str:
    if e["ip_origen"] == "127.0.0.1":
        return "RUIDO_SISTEMA"

    if e["tipo_logon"] == "4":
        if e["subestado"] == "0xC000006A":
            return "SERVICIO_CREDENCIAL_ERRONEA"
        return "SERVICIO_FALLANDO"

    if e["tipo_logon"] in ("3", "10"):
        return "POSIBLE_ATAQUE_REMOTO"

    return "FALLO_NO_CLASIFICADO"


def analizar_eventos():
    resultados = []

    with open(DATA_FILE, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for fila in reader:
            evento = extraer_datos(fila["Message"])
            evento["clasificacion"] = clasificar_evento(evento)
            resultados.append(evento)
    print(f"📊 Eventos procesados: {len(resultados)}")

    return resultados

from pathlib import Path

def exportar_csv(eventos):
    salida = OUTPUT_DIR / "eventos_4625_analizados.csv"

    with open(salida, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=eventos[0].keys()
        )
        writer.writeheader()
        writer.writerows(eventos)

    print(f"\n📁 Archivo CSV generado en:\n{salida}")

