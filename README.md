# Windows Security Analytics – Detección de Fuerza Bruta

Proyecto educativo de **análisis de eventos de seguridad de Windows (Event ID 4625)** orientado a la **detección de ataques de fuerza bruta** mediante Python.

El objetivo es demostrar, de forma clara y reproducible, cómo construir un **pipeline de análisis tipo SIEM** a partir de logs, con parseo semántico, clasificación y generación de alertas.

---

## ¿Qué problema resuelve?

Los eventos **4625 (An account failed to log on)** son uno de los indicadores más importantes para detectar:

* Ataques de fuerza bruta
* Intentos de acceso remoto no autorizados
* Servicios mal configurados
* Ruido generado por el propio sistema

Este proyecto:

* Extrae información relevante desde el campo `Message`
* Clasifica los eventos por contexto
* Detecta patrones de fuerza bruta configurables
* Genera alertas claras y exporta resultados

---

## ¿Qué detecta actualmente?

* **Fuerza bruta remota** (Network / RDP)
* **Servicios fallando** (credenciales o estado)
* **Ruido del sistema** (localhost / procesos internos)

Las reglas son **configurables** y fácilmente extensibles.

---

## Arquitectura del proyecto

```
security_analytics/
│
├── data/
│   ├── raw/        # Logs simulados (CSV)
│   └── processed/  # Resultados analizados
│
├── src/
│   ├── main.py     # Orquestador del pipeline
│   ├── parser/     # Parseo de eventos Windows
│   ├── detection/  # Motores de detección
│   └── utils/      # Configuración y utilidades
│
└── README.md
```

---

## Configuración de detección

Las reglas se definen en:

```
src/utils/config.py
```

Ejemplo:

```python
DETECCION_FUERZA_BRUTA = {
    "umbral_intentos": 3,
    "clasificacion_objetivo": "POSIBLE_ATAQUE_REMOTO",
    "logon_types": ["3", "10"],
}
```

Esto permite ajustar la detección **sin modificar la lógica**.

---

## Cómo ejecutar el proyecto

### 1️.- Requisitos

* Python 3.10+
* Windows (para logs reales, opcional)

### 2️.- Ejecutar análisis

Desde la raíz del proyecto:

```bash
python -m src.main
```

---

## Ejemplo de salida

```text
- Eventos procesados: 5

- ALERTAS DE SEGURIDAD ---

- FUERZA BRUTA | IP: 192.168.1.50 | Usuario: admin | Intentos: 3
```

Además, se genera un archivo:

```
data/processed/eventos_4625_analizados.csv
```

---

## Datos

El proyecto incluye **logs simulados** en formato CSV para evitar el uso de información sensible y permitir la reproducción del análisis por cualquier usuario.

---

## Posibles mejoras

* Ventanas de tiempo (time-based detection)
* Soporte para eventos 4624 (logon exitoso)
* Exportación a JSON / Elastic / Splunk
* Visualización
* Tests automáticos

---

## Enfoque educativo

Este proyecto está pensado como:

* Portafolio de ciberseguridad
* Material de aprendizaje SOC / Blue Team
* Base para un mini-SIEM

---

## Disclaimer

Este proyecto es **educativo**. No reemplaza herramientas SIEM profesionales ni debe usarse como única medida de seguridad.

---

Autor: Ricardo Cordova
