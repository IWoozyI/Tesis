# Mobile Security Analyzer

Aplicación de escritorio (Electron) que unifica herramientas de ciberseguridad para evaluar proyectos móviles según el **OWASP Mobile Top 10 2024**.

## Herramientas integradas

| Herramienta | Función | Riesgos OWASP |
|-------------|---------|---------------|
| **MobSF** | Análisis estático de APK/IPA/AAB | M3, M5–M10 |
| **Semgrep** | SAST de código fuente | M1, M3–M6, M9–M10 |
| **Gitleaks** | Detección de secretos | M1 |
| **Trivy** | SCA, misconfiguraciones, secretos | M2, M8 |

## Requisitos

- **Node.js** 18+
- **Semgrep**, **Gitleaks** y **Trivy** instalados y disponibles en el PATH
- **Docker** (opcional, para MobSF)

### Instalación automática (recomendado)

Desde la app, ve a **Herramientas → Instalación automática**:

- **Gitleaks** y **Trivy** — se descargan directamente desde GitHub
- **Semgrep** — se instala vía pip (requiere [Python 3](https://python.org))
- **MobSF** — levanta el contenedor Docker automáticamente

Las herramientas se guardan en la carpeta local de la app y se agregan al **PATH del usuario** de Windows.

### Instalación manual (alternativa)

```powershell
pip install semgrep
# Gitleaks: https://github.com/gitleaks/gitleaks/releases
# Trivy: https://github.com/aquasecurity/trivy/releases
```

## Uso

```bash
npm install
npm start
```

### Flujo de análisis

1. **Seleccionar carpeta** del proyecto móvil (React Native, Android nativo, etc.)
2. **Elegir riesgos OWASP** a evaluar (M1–M10)
3. Las herramientas se activan automáticamente según el riesgo seleccionado
4. **Iniciar análisis** y revisar hallazgos
5. **Exportar reporte HTML** consolidado

### MobSF (análisis de binarios)

MobSF analiza archivos APK, IPA o AAB encontrados en el proyecto.

```bash
docker compose up -d
```

Configura en la app (**Herramientas → Configuración MobSF**):

- **URL:** `http://127.0.0.1:8000`
- **API Key:** `msa-demo-key-2024` (definida en `docker-compose.yml`)

> Compila tu app antes del análisis MobSF. Ejemplo React Native:
> `cd android && ./gradlew assembleDebug`

## Estructura del proyecto

```
├── main.js              # Proceso principal Electron + orquestación
├── preload.js           # Bridge IPC seguro
├── lib/
│   ├── mobsf.js         # Cliente API MobSF
│   └── owasp.js         # Mapeo OWASP Mobile Top 10
├── config/
│   └── semgrep-mobile.yml  # Reglas SAST móviles
├── renderer/            # Interfaz de usuario
├── docker-compose.yml   # Servidor MobSF
└── package.json
```

## OWASP Mobile Top 10 2024

| ID | Riesgo |
|----|--------|
| M1 | Improper Credential Usage |
| M2 | Inadequate Supply Chain Security |
| M3 | Insecure Authentication / Authorization |
| M4 | Insufficient Input / Output Validation |
| M5 | Insecure Communication |
| M6 | Inadequate Privacy Controls |
| M7 | Insufficient Binary Protections |
| M8 | Security Misconfiguration |
| M9 | Insecure Data Storage |
| M10 | Insufficient Cryptography |
