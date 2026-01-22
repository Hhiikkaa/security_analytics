import csv
from pathlib import Path

DATA_FILE = Path("C:/logs_windows/security_4625_raw.csv")


def leer_eventos():
    eventos = []

    with open(DATA_FILE, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for fila in reader:
            eventos.append(fila)

    return eventos


if __name__ == "__main__":
    eventos = leer_eventos()

    print(f"Total eventos 4625: {len(eventos)}")
    print("\nPrimer evento completo:\n")
    print(eventos[0])

    print("\nContenido de Properties (separado por |):\n")
    print(eventos[0]["Properties"])
