# IoC Processor & VirusTotal Enricher

Herramienta en Python para la **extracción, normalización, neutralización y enriquecimiento de Indicadores de Compromiso (IoCs)** a partir de texto, alertas, logs o archivos generados durante actividades de SOC, Threat Intelligence, DFIR y respuesta a incidentes.

El objetivo del proyecto es simplificar una tarea habitual para los analistas de seguridad: recibir información con IoCs en diferentes formatos, identificarlos automáticamente, normalizarlos mediante **Refang**, consultar reputación cuando corresponda y generar una salida segura mediante **Defang**.

---

## Características

Actualmente la herramienta permite identificar:

* IPv4
* IPv6
* URLs
* Dominios / FQDN
* Direcciones de correo electrónico
* Rutas de archivos Windows
* Rutas UNC
* Rutas Linux/Unix

Además:

* Reconoce IoCs en formato **fanged** y **defanged**.
* Normaliza automáticamente los indicadores antes de analizarlos.
* Realiza consultas de reputación en VirusTotal para los tipos compatibles.
* Evita consultas innecesarias de IP privadas/no globales por defecto.
* Implementa manejo de errores HTTP.
* Permite limitar la cantidad de consultas realizadas a VirusTotal.
* Genera resultados en formato JSON.
* Puede ejecutarse directamente sobre un IoC o sobre un archivo de texto.
* Permite trabajar únicamente como extractor, sin utilizar VirusTotal.

---

# ¿Qué es Defang / Refang?

Durante una investigación es habitual compartir indicadores potencialmente maliciosos.

Por ejemplo:

```text
https://malicious-domain.com/payload
8.8.8.8
attacker@malicious-domain.com
```

Compartirlos directamente puede provocar que una aplicación los convierta automáticamente en enlaces, realice consultas DNS o genere una previsualización.

Por este motivo se utiliza **Defanging**:

```text
hxxps://malicious-domain[.]com/payload
8[.]8[.]8[.]8
attacker[@]malicious-domain[.]com
```

La herramienta trabaja siguiendo una lógica sencilla:

```text
Entrada
   │
   ▼
Extracción de IoCs
   │
   ▼
Refang / Normalización
   │
   ▼
Validación
   │
   ├── VirusTotal
   │
   ▼
Clasificación
   │
   ▼
Defang
   │
   ▼
JSON / Consola / Automatización
```

La idea es:

> **Normalizar para analizar. Neutralizar para compartir.**

---

# Requisitos

Se recomienda utilizar:

```text
Python 3.10+
```

Dependencia principal:

```text
aiohttp
```

Instalación:

```bash
pip install aiohttp
```

También puede utilizarse:

```bash
python -m pip install aiohttp
```

En Windows:

```powershell
py -m pip install aiohttp
```

---

# Instalación

Clonar el repositorio:

```bash
git https://github.com/NoTrustedx/ioc-enrichment-tool.git
```

Ingresar al directorio:

```bash
cd ioc-enrichment-tool
```

Instalar las dependencias:

```bash
pip install aiohttp
```

---

# Configuración de VirusTotal

Para utilizar el módulo de enriquecimiento se necesita una API Key de VirusTotal.

Por razones de seguridad, **no se recomienda almacenar la API Key directamente dentro del código**.

La herramienta utiliza la variable de entorno:

```text
VT_API_KEY
```

## Windows PowerShell

```powershell
$env:VT_API_KEY="TU_API_KEY"
```

Verificar:

```powershell
echo $env:VT_API_KEY
```

## Linux / macOS

```bash
export VT_API_KEY="TU_API_KEY"
```

Verificar:

```bash
echo $VT_API_KEY
```

> Nunca publiques tu API Key en GitHub.

Se recomienda agregar archivos de configuración sensibles al `.gitignore` cuando corresponda.

---

# Uso

## 1. Analizar un archivo

Ejemplo:

```bash
python ioc.py --file alerta.txt
```

Contenido de `alerta.txt`:

```text
Se identificó comunicación sospechosa con:

8.8.8[.]8

hxxps[:]//evil-tracker[.]xyz/login

Correo asociado:

attacker[@]evil-tracker[.]xyz

Archivo observado:

C:\Windows\Temp\payload.exe
```

La herramienta extraerá automáticamente los indicadores encontrados.

---

# 2. Analizar un IoC directamente

IPv4:

```bash
python ioc.py --ioc "8.8.8[.]8"
```

Dominio:

```bash
python ioc.py --ioc "malicious-domain[.]com"
```

URL:

```bash
python ioc.py --ioc "hxxps[:]//malicious-domain[.]com/login"
```

Correo electrónico:

```bash
python ioc.py --ioc "attacker[@]malicious-domain[.]com"
```

También se pueden enviar varios indicadores dentro de una misma cadena:

```bash
python ioc.py --ioc "8.8.8[.]8 attacker[@]evil[.]com hxxps[:]//evil[.]com/login"
```

---

# 3. Ejecutar sin VirusTotal

Si solo se desea utilizar el motor de extracción y normalización:

```bash
python ioc.py --file alerta.txt --no-vt
```

Esto es especialmente útil para:

* Pruebas.
* Pipelines internos.
* Procesamiento masivo.
* Normalización previa al SIEM.
* Automatizaciones SOAR.
* Evitar consumo innecesario de API.

---

# 4. Guardar resultados

Para guardar los resultados en formato JSON:

```bash
python ioc.py --file alerta.txt --output resultado.json
```

El flujo sería:

```text
alerta.txt
    │
    ▼
  ioc.py
    │
    ▼
Extracción
    │
    ▼
Normalización
    │
    ▼
VirusTotal
    │
    ▼
Defang
    │
    ▼
resultado.json
```

---

# 5. Ver opciones disponibles

```bash
python ioc.py --help
```

Entre los parámetros disponibles se encuentran:

```text
--ioc
--file
--no-vt
--rpm
--include-private-ips
--output
```

---

# Ejemplo de salida

```json
{
  "ipv4": [
    {
      "ioc_fanged": "8.8.8.8",
      "ioc_defanged": "8[.]8[.]8[.]8",
      "virustotal": {
        "malicious": 0,
        "suspicious": 0,
        "verdict": "CLEAN"
      }
    }
  ],
  "urls": [
    {
      "ioc_fanged": "https://evil-tracker.xyz/login",
      "ioc_defanged": "hxxps://evil-tracker[.]xyz/login"
    }
  ],
  "emails": [
    {
      "ioc_fanged": "attacker@evil-tracker.xyz",
      "ioc_defanged": "attacker[@]evil-tracker[.]xyz"
    }
  ],
  "file_paths": [
    {
      "ioc_fanged": "C:\\Windows\\Temp\\payload.exe",
      "path_type": "WINDOWS"
    }
  ]
}
```

---

# IoCs compatibles

| Tipo         | Extracción | Refang | Defang | Enriquecimiento VT |
| ------------ | ---------- | ------ | ------ | ------------------ |
| IPv4         | ✅          | ✅      | ✅      | ✅                  |
| IPv6         | ✅          | ✅      | ✅      | ✅                  |
| URL          | ✅          | ✅      | ✅      | ✅                  |
| Dominio      | ✅          | ✅      | ✅      | ✅                  |
| Email        | ✅          | ✅      | ✅      | N/A                |
| Windows Path | ✅          | N/A    | N/A    | N/A                |
| UNC Path     | ✅          | N/A    | N/A    | N/A                |
| Linux Path   | ✅          | N/A    | N/A    | N/A                |

---

# Consideraciones sobre IP privadas

Por defecto, la herramienta evita enviar direcciones IP privadas o no globales a servicios externos.

Ejemplos:

```text
10.10.10.20
172.16.20.30
192.168.1.50
```

Esto ayuda a evitar consultas innecesarias y reduce la exposición de información relacionada con infraestructura interna.

Si existe un caso de uso específico, puede utilizarse:

```bash
python ioc.py --file alerta.txt --include-private-ips
```

Utilizar esta opción únicamente cuando sea realmente necesario.

---

# Casos de uso

La herramienta puede utilizarse en actividades como:

### SOC

Procesamiento de alertas provenientes de:

```text
SIEM
EDR
NDR
IDS/IPS
Email Security
Firewalls
```

### Threat Intelligence

Normalización y enriquecimiento de indicadores obtenidos desde:

```text
Threat feeds
Informes técnicos
Blogs
Malware reports
OSINT
MISP
TIPs
```

### Incident Response / DFIR

Extracción rápida de indicadores encontrados durante una investigación:

```text
IPs
C2
Dominios
URLs
Correos
Rutas de malware
Artefactos del sistema
```

### SOAR

Puede utilizarse como base para automatizar pipelines:

```text
SIEM
 │
 ▼
Alerta
 │
 ▼
IoC Processor
 │
 ├── Refang
 │
 ├── Validate
 │
 ├── VirusTotal
 │
 └── Defang
 │
 ▼
SOAR / Ticket
 │
 ▼
Analista SOC
```

---

# Seguridad

Este proyecto está diseñado para facilitar actividades defensivas de ciberseguridad.

Se recomienda:

* No publicar API Keys.
* No subir información confidencial de investigaciones.
* Evaluar qué información puede enviarse a servicios externos.
* Mantener neutralizados los IoCs cuando sean compartidos.
* Revisar las condiciones de uso y límites de las APIs utilizadas.
* No enviar indicadores internos o sensibles sin evaluar previamente el impacto.

---

# Roadmap

Algunas mejoras previstas:

* [ ] MD5
* [ ] SHA-1
* [ ] SHA-256
* [ ] SHA-512
* [ ] CVE
* [ ] ASN
* [ ] Extracción de nombres de archivos
* [ ] Integración con AbuseIPDB
* [ ] Integración con AlienVault OTX
* [ ] Integración con MISP
* [ ] Exportación CSV
* [ ] Exportación HTML
* [ ] Vista tipo tabla en consola
* [ ] Scoring de riesgo
* [ ] Confidence Score
* [ ] Caché local para evitar consultas duplicadas
* [ ] Integración con SIEM/SOAR
* [ ] Procesamiento de múltiples archivos
* [ ] API REST
* [ ] Contenedor Docker

La evolución esperada es:

```text
                    IOC PROCESSOR
                          │
          ┌───────────────┼───────────────┐
          ▼               ▼               ▼
     VirusTotal       AbuseIPDB          OTX
          │               │               │
          └───────────────┼───────────────┘
                          ▼
                   Correlation Engine
                          │
                          ▼
                 Risk + Confidence
                          │
                          ▼
               JSON / CSV / SIEM / SOAR
```

---

# Contribuciones

Las contribuciones, sugerencias y mejoras son bienvenidas.

Puedes:

* Abrir un `Issue`.
* Proponer nuevas expresiones de extracción.
* Reportar falsos positivos.
* Incorporar nuevas fuentes de Threat Intelligence.
* Proponer mejoras para automatización SOC/SOAR.
* Enviar un Pull Request.

---

# Disclaimer

Esta herramienta ha sido desarrollada con fines educativos, defensivos y de apoyo a actividades de ciberseguridad.

El usuario es responsable del uso que haga de las APIs externas, indicadores procesados y datos enviados a servicios de terceros.

El proyecto no sustituye la validación y análisis realizado por un analista de seguridad.

---

## Autor
ErickO.
Proyecto orientado a:

**Cybersecurity · SOC · Threat Intelligence · DFIR · Incident Response · Blue Team · SecOps**

Si este proyecto te resulta útil, puedes darle una ⭐ al repositorio y compartir tus sugerencias para continuar mejorándolo.
