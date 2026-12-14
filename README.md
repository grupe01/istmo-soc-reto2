# Istmo SOC — Reto #2: Blindaje Perimetral y WAF para Portal Web Transaccional.

![Estado](https://img.shields.io/badge/Estado-Completado-brightgreen?style=for-the-badge)
![WAF](https://img.shields.io/badge/WAF-ModSecurity_v3_%7C_OWASP_CRS-blue?style=for-the-badge)
![NGFW](https://img.shields.io/badge/NGFW-FortiGate_VM-red?style=for-the-badge)
![SIEM](https://img.shields.io/badge/SIEM%2FXDR-Wazuh_v4.9.0-005571?style=for-the-badge)
![ITAM](https://img.shields.io/badge/ITAM%2FCMDB-GLPI_%2B_MariaDB-orange?style=for-the-badge)

Documentación técnica e Infraestructura como Código (IaC) del **Reto #2** desarrollado para la **Cooperativa Istmeña de Ahorro** (`portal.coopistmena.pa`), en el marco de la asignatura **EID1067 — Técnicas de Seguridad Informática I (Enfoque Defensivo)** del Instituto Técnico Superior Especializado (ITSE).

---

## 1. Introducción y Contexto del Reto

La **Cooperativa Istmeña de Ahorro** opera un portal transaccional web expuesto a Internet para sus más de 4,000 socios. Debido a restricciones operativas y continuidad de negocio en fechas críticas (quincena), **no es posible modificar ni detener el código fuente** de la aplicación web vulnerable (`OWASP Juice Shop`) de forma inmediata.

> **Pregunta Esencial del Reto:**  
> *¿Cómo proteger una aplicación web vulnerable en producción contra ataques OWASP Top 10 cuando no se puede parchear su código fuente de inmediato, garantizando además visibilidad centralizada en el SOC y trazabilidad de activos?*

### Solución Arquitectónica Implementada
1. **Perímetro de Red (Capas 3/4):** Firewall de Próxima Generación (**FortiGate VM**) con inspección de estado, bloqueo explícito de tráfico HTTP plano (`80/tcp`) y publicación controlada mediante Virtual IP (`443/tcp` -> `8443/tcp`).
2. **Perímetro de Aplicación (Capa 7):** Proxy inverso **Nginx + ModSecurity v3 (OWASP CRS)** en Docker con cifrado TLS (`CN=portal.coopistmena.pa`), cabeceras de endurecimiento (`HSTS`, `CSP`), `PARANOIA=2`, *Rate Limiting* (`HTTP 429`) y **Parches Virtuales (*Virtual Patching*)** dedicados.
3. **Observabilidad SOC e Inventario ITAM:** Centralización de telemetría en **Wazuh SIEM/XDR v4.9.0** (logs JSON del WAF, Syslog de FortiGate y eventos de Windows Server + Sysmon) e inventario automatizado en **GLPI + MariaDB**.

---

## 2. Matriz de Cumplimiento: Objetivos, Alcance Mínimo y Excelencia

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
| **Mínimo** | Proxy inverso WAF delante de app web | Contenedor `coop-waf` (`owasp/modsecurity-crs:nginx`) filtrando tráfico hacia `coop-portal` (`bkimminich/juice-shop`) en red aislada `waf_net`. | Completado |
| **Mínimo** | Publicación perimetral controlada | VIP en FortiGate (`192.168.211.130:443` -> `10.10.10.20:8443`) y bloqueo explícito de puerto `80/tcp`. | Completado |
| **Mínimo** | Monitoreo SIEM e inventario ITAM | Agentes activos en Wazuh v4.9.0 y activos Linux/Windows registrados en GLPI (`10.10.10.20:8080`). | Completado |
| **Excelencia** | Cifrado TLS extremo + Cabeceras HTTP | Certificado X.509 (`portal.coopistmena.pa`) + `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` y `X-Content-Type-Options`. | Completado |
| **Excelencia** | `PARANOIA=2` + Control de Falsos Positivos | Motor CRS en nivel 2 con exclusiones quirúrgicas (`920350`, `920420`, `942430`, `942431`) en `custom-rules.conf`. | Completado |
| **Excelencia** | Parches Virtuales (*Virtual Patching*) | Reglas `100501` (SQLi Bypass en `/rest/user/login`) y `100502` (SQLi en `/rest/products/search`). | Completado |
| **Excelencia** | *Rate Limiting* en Capa 7 | Limitación de peticiones por segundo en Nginx (`rate_limit.conf`) respondiendo `HTTP 429 Too Many Requests`. | Completado |
| **Excelencia** | Correlación SIEM por Severidad + MITRE | Reglas Wazuh `100201` (Nivel 7), `100202` (Nivel 10), `100203` (Nivel 13) y `100010` (Nivel 12 - `T1070.001`). | Completado |

---

## 3. Topología y Direccionamiento del Entorno

![Topología de Red y Direccionamiento IP - Istmo SOC](docs/assets/topologia-entorno.png)

| Host / Dispositivo | Sistema Operativo / Rol | Interfaz / Red | Dirección IP | Servicios / Puertos Clave |
| :--- | :--- | :--- | :--- | :--- |
| **Kali Linux** | Kali GNU/Linux (Atacante) | `eth0` (`VMnet8`) | `192.168.211.129` | `curl`, `nmap`, `sqlmap`, `nikto` |
| **FortiGate VM** | FortiOS (NGFW Perimetral) | `port1` (`VMnet8`) / `port2` (`VMnet2`) | `192.168.211.130` / `10.10.10.1` | VIP `443->8443`, Syslog `514/UDP` |
| **`lortcloud`** | Ubuntu 24.04.5 LTS (Docker Host) | `ens33` (`VMnet2`) | `10.10.10.20` | WAF (`8443`), Wazuh (`443`), GLPI (`8080`) |
| **`WIN-338GMM9KH4Q`** | Windows Server 2022 (Corporativo) | `Ethernet0` (`VMnet2`) | `10.10.10.30` | Wazuh Agent, Sysmon64, GLPI Agent |

---

## 4. Estructura del Repositorio

```text
istmo-soc-reto2/
├── README.md                                      # Documentación principal y guía de despliegue Docker
├── .gitignore                                     # Exclusión de llaves privadas (*.key), logs y respaldos (*.tar)
├── coop-waf/
│   ├── docker-compose.yml                         # Orquestación WAF ModSecurity v3 (TLS 8443) + Juice Shop
│   └── rules/
│       ├── custom-rules.conf                      # Exclusiones CRS para PARANOIA=2 (falsos positivos < 5 %)
│       └── virtual-patches.conf                   # Parches virtuales personalizados (IDs 100501 y 100502)
├── glpi/
│   └── docker-compose.yml                         # Stack ITAM/CMDB (GLPI + MariaDB 10.11 en puerto 8080)
├── wazuh/
│   └── local_rules.xml                            # Reglas de correlación SIEM (100200-100203 y 100010)
└── docs/
    ├── 01-configuracion-entorno-y-hardening.md    # Topología VMware, IPs y bastionado CIS
    ├── 02-perimetro-ngfw-fortigate.md             # Interfaces FortiGate, VIP (443->8443), políticas y Syslog
    ├── 03-despliegue-docker-waf-modsecurity.md    # Detalle técnico del WAF, TLS y parches virtuales
    ├── 04-observabilidad-siem-wazuh-e-itam-glpi.md # Integración SIEM Wazuh v4.9.0 e inventario GLPI
    ├── 05-validacion-redteam-y-excelencia.md      # Pruebas Kali (WAF On vs Off), Rate Limiting y Forense
    └── assets/                                    # Diagrama de topología y evidencias visuales
```

---

## 5. Despliegue de Contenedores desde este Repositorio

### Requisitos Previos en Ubuntu (`10.10.10.20`)
- Docker Engine y Docker Compose v2 (`docker compose version`).
- Parámetro de kernel requerido por OpenSearch (Wazuh Indexer):
  ```bash
  echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf && sudo sysctl -p
  ```

### 1. Clonar el repositorio y preparar artefactos locales excluidos por `.gitignore`
```bash
git clone [https://github.com/grupe01/istmo-soc-reto2.git](https://github.com/grupe01/istmo-soc-reto2.git)
cd istmo-soc-reto2

# Crear directorios locales de certificados, logs y cabeceras Nginx para coop-waf
mkdir -p coop-waf/certs coop-waf/logs coop-waf/nginx

# Generar certificado X.509 autofirmado para TLS (8443)
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout coop-waf/certs/cooperativa.key \
  -out coop-waf/certs/cooperativa.crt \
  -subj "/C=PA/ST=Panama/L=Panama/O=Cooperativa Istmena de Ahorro/OU=TI/CN=portal.coopistmena.pa"

# Crear políticas de Rate Limiting y cabeceras HTTP de seguridad
echo 'limit_req_zone $binary_remote_addr zone=coop_limit:10m rate=10r/s;' > coop-waf/nginx/rate_limit.conf
cat << 'EOF' > coop-waf/nginx/security_headers.conf
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: https:; frame-ancestors 'self';" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
EOF
```

### 2. Levantar el WAF ModSecurity v3 + Portal Web (`coop-waf/`)
```bash
cd coop-waf
sudo docker compose up -d
sudo docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
```

### 3. Levantar el Inventario ITAM/CMDB (`glpi/`) y cargar reglas SIEM (`wazuh/`)
```bash
# Desplegar GLPI + MariaDB en puerto 8080
cd ../glpi
sudo docker compose up -d

# Cargar reglas personalizadas de correlación en el contenedor Wazuh Manager
cd ..
sudo docker cp wazuh/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

### 4. Despliegue Offline (Sin conexión a Internet)
Si se cuenta con el respaldo empaquetado mediante `docker save`:
```bash
sudo docker load -i ~/istmo-soc/offline-images/coop-waf-portal.tar
cd ~/istmo-soc-reto2/coop-waf && sudo docker compose up -d
```

---

## 6. Documentación Detallada Paso a Paso (Índice Modular)

| Fase | Documento | Contenido Técnico Cubierto |
| :---: | :--- | :--- |
| **01** | [Configuración del Entorno y Hardening](docs/01-configuracion-entorno-y-hardening.md) | Segmentación de redes VMware, plan de direccionamiento IP, bastionado CIS en Ubuntu (`Lynis`) y Windows Server (`PowerShell`). |
| **02** | [Perímetro NGFW FortiGate](docs/02-perimetro-ngfw-fortigate.md) | Configuración de interfaces `port1`/`port2`, Virtual IP (`443` -> `8443`), políticas de firewall, envío de Syslog y contención de IP atacante. |
| **03** | [Despliegue Docker: WAF ModSecurity v3 y Portal](docs/03-despliegue-docker-waf-modsecurity.md) | Anatomía de `docker-compose.yml`, TLS, cabeceras HSTS/CSP, `PARANOIA=2`, *Rate Limiting* (`429`) y parches virtuales `100501` / `100502`. |
| **04** | [Observabilidad SIEM (Wazuh) e Inventario ITAM (GLPI)](docs/04-observabilidad-siem-wazuh-e-itam-glpi.md) | Despliegue de Wazuh v4.9.0, pipeline `rsyslog` desde `audit.log`, reglas `100200`–`100203` y `100010` (`Event ID 1102`), y despliegue de GLPI + MariaDB. |
| **05** | [Validación Red Team, Pruebas Comparativas y Forense](docs/05-validacion-redteam-y-excelencia.md) | Batería de pruebas desde Kali Linux (WAF `On` vs `Off`), resultados en Wazuh Dashboard y preservación forense con `sha256sum`. |

----
