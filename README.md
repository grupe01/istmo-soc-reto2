[README.MD](https://github.com/user-attachments/files/35760840/README.MD)
# 🛡️ Istmo SOC — Reto #2: Blindaje Perimetral y WAF para Portal Web Transaccional

![Estado](https://img.shields.io/badge/Estado-Completado-brightgreen?style=for-the-badge)
![WAF](https://img.shields.io/badge/WAF-ModSecurity_v3_%7C_OWASP_CRS-blue?style=for-the-badge)
![NGFW](https://img.shields.io/badge/NGFW-FortiGate_VM-red?style=for-the-badge)
![SIEM](https://img.shields.io/badge/SIEM%2FXDR-Wazuh_v4.9.0-005571?style=for-the-badge)
![ITAM](https://img.shields.io/badge/ITAM%2FCMDB-GLPI_%2B_MariaDB-orange?style=for-the-badge)

Documentación técnica e Infraestructura como Código (IaC) del **Reto #2** desarrollado para la **Cooperativa Istmeña de Ahorro** (`portal.coopistmena.pa`), en el marco de la asignatura **EID1067 — Técnicas de Seguridad Informática I (Enfoque Defensivo)** del Instituto Técnico Superior Especializado (ITSE).

---

## 📋 1. Introducción y Contexto del Reto

La **Cooperativa Istmeña de Ahorro** opera un portal transaccional web expuesto a Internet para sus más de 4,000 socios. Debido a restricciones operativas y continuidad de negocio en fechas críticas (quincena), **no es posible modificar ni detener el código fuente** de la aplicación web vulnerable (`OWASP Juice Shop`) de forma inmediata.

> **Pregunta Esencial del Reto:**  
> *¿Cómo proteger una aplicación web vulnerable en producción contra ataques OWASP Top 10 cuando no se puede parchear su código fuente de inmediato, garantizando además visibilidad centralizada en el SOC y trazabilidad de activos?*

### Solución Arquitectónica Implementada
Se diseñó e implementó una arquitectura de **Defensa en Profundidad (DiD)** segmentada en capas:
1. **Perímetro de Red (Capas 3/4):** Firewall de Próxima Generación (**FortiGate VM**) con inspección de estado, bloqueo explícito de tráfico HTTP plano (`80/tcp`) y publicación controlada mediante Virtual IP (`443/tcp` $\rightarrow$ `8443/tcp`).
2. **Perímetro de Aplicación (Capa 7):** Proxy inverso **Nginx + ModSecurity v3 (OWASP CRS)** en Docker con cifrado TLS (`CN=portal.coopistmena.pa`), cabeceras de endurecimiento (`HSTS`, `CSP`), `PARANOIA=2`, *Rate Limiting* (`HTTP 429`) y **Parches Virtuales (*Virtual Patching*)** dedicados.
3. **Observabilidad SOC e Inventario ITAM:** Centralización de telemetría en **Wazuh SIEM/XDR v4.9.0** (logs JSON del WAF, Syslog de FortiGate y eventos de Windows Server + Sysmon) e inventario automatizado en **GLPI + MariaDB**.

---

## 🎯 2. Matriz de Cumplimiento: Objetivos, Alcance Mínimo y Excelencia

### Objetivos del Proyecto
- [x] **Objetivo General:** Proteger el portal transaccional web de una organización financiera mediante controles perimetrales y de Capa 7 sin alterar el código fuente de la aplicación vulnerable.
- [x] **Objetivo Específico 1 (Perímetro):** Segmentar la topología de red en VMware (`VMnet8` WAN / `VMnet2` LAN) y configurar reglas de enrutamiento y NAT/VIP seguro en FortiGate.
- [x] **Objetivo Específico 2 (WAF & TLS):** Desplegar ModSecurity v3 como proxy inverso con certificado X.509 propio y cabeceras HTTP seguras.
- [x] **Objetivo Específico 3 (Virtual Patching & Tuning):** Configurar `PARANOIA=2` con exclusiones de falsos positivos y crear parches virtuales (`100501` y `100502`) contra SQL Injection.
- [x] **Objetivo Específico 4 (SIEM & ITAM):** Correlacionar alertas multi-nivel en Wazuh (`100200`–`100203` y `100010`) e inventariar los servidores híbridos en GLPI.
- [x] **Objetivo Específico 5 (Hardening & Forense):** Auditar y endurecer los sistemas operativos base (CIS / Lynis / PowerShell) y preservar evidencia volátil con integridad `SHA-256`.

### Criterios de Alcance Mínimo vs. Alcance de Excelencia

| Nivel | Criterio Técnico | Implementación Realizada | Estado |
| :--- | :--- | :--- | :---: |
| **Mínimo** | Proxy inverso WAF delante de app web | Contenedor `coop-waf` (`owasp/modsecurity-crs:nginx`) filtrando tráfico hacia `coop-portal` (`bkimminich/juice-shop`) en red aislada `waf_net`. | ✅ |
| **Mínimo** | Publicación perimetral controlada | VIP en FortiGate (`192.168.211.130:443` $\rightarrow$ `10.10.10.20:8443`) y bloqueo explícito de puerto `80/tcp`. | ✅ |
| **Mínimo** | Monitoreo SIEM e inventario ITAM | Agentes activos en Wazuh v4.9.0 y activos Linux/Windows registrados en GLPI (`10.10.10.20:8080`). | ✅ |
| **Excelencia** | Cifrado TLS extremo + Cabeceras HTTP | Certificado X.509 (`portal.coopistmena.pa`) + `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` y `X-Content-Type-Options`. | ✅ |
| **Excelencia** | `PARANOIA=2` + Control de Falsos Positivos | Motor CRS en nivel 2 con exclusiones quirúrgicas (`920350`, `920420`, `942430`, `942431`) en `custom-rules.conf`. | ✅ |
| **Excelencia** | Parches Virtuales (*Virtual Patching*) | Reglas `100501` (SQLi Bypass en `/rest/user/login`) y `100502` (SQLi en `/rest/products/search`). | ✅ |
| **Excelencia** | *Rate Limiting* en Capa 7 | Limitación de peticiones por segundo en Nginx (`rate_limit.conf`) respondiendo `HTTP 429 Too Many Requests`. | ✅ |
| **Excelencia** | Correlación SIEM por Severidad + MITRE | Reglas Wazuh `100201` (Nivel 7), `100202` (Nivel 10), `100203` (Nivel 13) y `100010` (Nivel 12 - `T1070.001`). | ✅ |

---

## 🏗️ 3. Topología y Direccionamiento del Entorno

```text
[ Kali Linux (Red Team) ] 192.168.211.129 (VMnet8 - WAN)
           │
           ▼  HTTPS (443/tcp) | HTTP (80/tcp -> DENY)
┌─────────────────────────────────────────────────────────┐
│             NGFW FortiGate VM (Perímetro)               │
│   port1 (WAN): 192.168.211.130  │  port2 (LAN): 10.10.10.1
└──────────────────────────┬──────────────────────────────┘
                           │  VIP Port Forward (443 -> 8443)
                           ▼  Segmento Interno VMnet2 (10.10.10.0/24)
┌────────────────────────────────────────────────────────────────────────┐
│  Servidor Ubuntu 24.04.5 LTS (`lortcloud` - 10.10.10.20)               │
│  ├── [Docker: coop-waf]       :8443 (TLS / ModSecurity v3 / CRS P2)    │
│  │      └──▶ [Docker: coop-portal] :3000 (OWASP Juice Shop - Aislado)  │
│  ├── [Docker: wazuh-cluster]  :443 (Dashboard), :1514 (Agentes), :514  │
│  └── [Docker: glpi-app + db]  :8080 (GLPI ITAM) + MariaDB 10.11 (:3306)│
└────────────────────────────────────────────────────────────────────────┘
                           ▲  Agente Wazuh + Sysmon + GLPI Agent
                           │
┌────────────────────────────────────────────────────────────────────────┐
│  Servidor Corporativo Windows Server 2022 (`WIN-338GMM9KH4Q`)          │
│  IP LAN: 10.10.10.30/24 (VMnet2)                                       │
└────────────────────────────────────────────────────────────────────────┘
```

| Host / Dispositivo | Sistema Operativo / Rol | Interfaz / Red | Dirección IP | Servicios / Puertos Clave |
| :--- | :--- | :--- | :--- | :--- |
| **Kali Linux** | Kali GNU/Linux (Atacante) | `eth0` (`VMnet8`) | `192.168.211.129` | `curl`, `nmap`, `sqlmap`, `nikto` |
| **FortiGate VM** | FortiOS (NGFW Perimetral) | `port1` (`VMnet8`) / `port2` (`VMnet2`) | `192.168.211.130` / `10.10.10.1` | VIP `443->8443`, Syslog `514/UDP` |
| **`lortcloud`** | Ubuntu 24.04.5 LTS (Docker Host) | `ens33` (`VMnet2`) | `10.10.10.20` | WAF (`8443`), Wazuh (`443`), GLPI (`8080`) |
| **`WIN-338GMM9KH4Q`** | Windows Server 2022 (Corporativo) | `Ethernet0` (`VMnet2`) | `10.10.10.30` | Wazuh Agent, Sysmon64, GLPI Agent |

---

## 🐳 4. Guía Rápida de Despliegue de Contenedores Docker

### Requisitos Previos en Ubuntu (`10.10.10.20`)
- Docker Engine y Docker Compose v2 (`docker compose version`).
- Parámetro de kernel requerido por OpenSearch (Wazuh Indexer):
  ```bash
  echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf && sudo sysctl -p
  ```

### Opción A: Despliegue Estándar (Con conexión a Internet)

1. **Levantar el stack WAF + Portal Web (`coop-waf` + `coop-portal`):**
   ```bash
   # Generar certificado TLS autofirmado para portal.coopistmena.pa (si no existe)
   mkdir -p coop-waf/certs coop-waf/logs
   openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
     -keyout coop-waf/certs/cooperativa.key \
     -out coop-waf/certs/cooperativa.crt \
     -subj "/C=PA/ST=Panama/L=Panama/O=Cooperativa Istmena/CN=portal.coopistmena.pa"

   cd coop-waf && sudo docker compose up -d
   ```

2. **Levantar el stack ITAM/CMDB (`GLPI + MariaDB`):**
   ```bash
   cd ../glpi && sudo docker compose up -d
   ```

3. **Levantar el clúster SIEM (`Wazuh v4.9.0`):**
   ```bash
   git clone [https://github.com/wazuh/wazuh-docker.git](https://github.com/wazuh/wazuh-docker.git) -b v4.9.0 wazuh-src
   cp wazuh/docker-compose.override.yml wazuh-src/single-node/
   cd wazuh-src/single-node
   sudo docker compose -f generate-indexer-certs.yml run --rm generator
   sudo docker compose up -d
   ```

### Opción B: Despliegue Offline (Entorno de Laboratorio sin Internet)
Si cuentas con el empaquetado de imágenes exportado (`coop-waf-portal.tar`), cárgalo antes de iniciar Compose:
```bash
sudo docker load -i offline-images/coop-waf-portal.tar
cd coop-waf && sudo docker compose up -d
```

### Verificación de Contenedores Operativos
```bash
sudo docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
```

---

## 📚 5. Documentación Detallada Paso a Paso (Índice Modular)

Cada fase técnica del proyecto está documentada de forma independiente en la carpeta `docs/`:

| Fase | Documento | Contenido Técnico Cubierto |
| :---: | :--- | :--- |
| **01** | [Configuración del Entorno y Hardening](docs/01-configuracion-entorno-y-hardening.md) | Segmentación de redes VMware, plan de direccionamiento IP, bastionado CIS en Ubuntu (`Lynis`) y Windows Server (`PowerShell`). |
| **02** | [Perímetro NGFW FortiGate](docs/02-perimetro-ngfw-fortigate.md) | Configuración de interfaces `port1`/`port2`, Virtual IP (`443` $\rightarrow$ `8443`), políticas de firewall, envío de Syslog y contención de IP atacante. |
| **03** | [Despliegue Docker: WAF ModSecurity v3 y Portal](docs/03-despliegue-docker-waf-modsecurity.md) | Anatomía de `docker-compose.yml`, TLS, cabeceras HSTS/CSP, `PARANOIA=2`, *Rate Limiting* (`429`) y parches virtuales `100501` / `100502`. |
| **04** | [Observabilidad SIEM (Wazuh) e Inventario ITAM (GLPI)](docs/04-observabilidad-siem-wazuh-e-itam-glpi.md) | Despliegue de Wazuh v4.9.0, pipeline `rsyslog` desde `audit.log`, reglas `100200`–`100203` y `100010` (`Event ID 1102`), y despliegue de GLPI + MariaDB. |
| **05** | [Validación Red Team, Pruebas Comparativas y Forense](docs/05-validacion-redteam-y-excelencia.md) | Batería de pruebas desde Kali Linux (WAF `On` vs `Off`), resultados en Wazuh Dashboard y preservación forense con `sha256sum`. |

---

## 👥 Equipo Consultor — Storm Warriors (`grupe01`)
- **Ernesto Gutiérrez** (`ernesto.gutierrez8273`) — *Líder de Proyecto / Arquitectura Perimetral y WAF*
- **Nicolás Perea** (`nicolas.perea8284`) — *Ingeniero SOC / Correlación SIEM Wazuh y Telemetría*
- **Joshep Rodríguez** (`joshep.rodriguez7796`) — *Especialista GRC, Hardening CIS e Inventario ITAM*
