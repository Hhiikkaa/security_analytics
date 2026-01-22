from src.parser.event_4625_message import analizar_eventos, exportar_csv
from src.detection.brute_force import detectar_fuerza_bruta

def main():
    eventos = analizar_eventos()

    print(f"\n📊 Eventos procesados: {len(eventos)}")

    if not eventos:
        print("⚠️ No hay eventos para analizar")
        return

    print("\n--- EVENTOS CLASIFICADOS ---\n")
    for e in eventos:
        print(e)

    # 🔐 Detección de fuerza bruta
    alertas = detectar_fuerza_bruta(eventos)

    print("\n🚨 ALERTAS DE SEGURIDAD ---\n")
    if not alertas:
        print("✅ No se detectaron ataques de fuerza bruta")
    else:
        for a in alertas:
            print(
                f"⚠️ FUERZA BRUTA | IP: {a['ip_origen']} | "
                f"Usuario: {a['usuario']} | Intentos: {a['intentos']}"
            )

    exportar_csv(eventos)


if __name__ == "__main__":
    main()

