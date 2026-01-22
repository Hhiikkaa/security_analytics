from collections import defaultdict
from src.utils.config import DETECCION_FUERZA_BRUTA


def detectar_fuerza_bruta(eventos):
    """
    Detecta posibles ataques de fuerza bruta usando configuración externa.
    """
    config = DETECCION_FUERZA_BRUTA
    conteo = defaultdict(int)

    for e in eventos:
        if e["clasificacion"] != config["clasificacion_objetivo"]:
            continue

        if e["tipo_logon"] not in config["logon_types"]:
            continue

        clave = (e["ip_origen"], e["usuario_fallido"])
        conteo[clave] += 1

    alertas = []

    for (ip, usuario), total in conteo.items():
        if total >= config["umbral_intentos"]:
            alertas.append({
                "ip_origen": ip,
                "usuario": usuario,
                "intentos": total,
                "tipo_alerta": "FUERZA_BRUTA"
            })

    return alertas
