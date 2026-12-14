# Fase 5: Validación Red Team, Pruebas Comparativas y Preservación Forense

[<- Anterior: Fase 4 — SIEM Wazuh e ITAM GLPI](04-observabilidad-siem-wazuh-e-itam-glpi.md) | [Volver al README principal ->](../README.md)
---
##  Control del Motor WAF en Ubuntu (Modo Activo vs. Desactivado)

Para ejecutar las pruebas comparativas desde el servidor anfitrión Ubuntu (`10.10.10.20`) sin detener el proxy inverso TLS, se alterna la variable `MODSEC_RULE_ENGINE` en `coop-waf/docker-compose.yml` (usa `~/istmo-soc-reto2/coop-waf` si clonaste el repositorio o `~/istmo-soc/coop-waf` desde la carpeta original del laboratorio):

### Apagar reglas de bloqueo del WAF (`MODSEC_RULE_ENGINE=Off`)
```bash
cd ~/istmo-soc-reto2/coop-waf
sed -i 's/MODSEC_RULE_ENGINE=On/MODSEC_RULE_ENGINE=Off/' docker-compose.yml
sudo docker compose up -d

# Verificar que el motor quedó apagado (debe mostrar: SecRuleEngine Off)
sudo docker exec coop-waf grep "SecRuleEngine" /etc/modsecurity.d/modsecurity.conf
```

### Encender reglas de bloqueo del WAF (`MODSEC_RULE_ENGINE=On`)
```bash
cd ~/istmo-soc-reto2/coop-waf
sed -i 's/MODSEC_RULE_ENGINE=Off/MODSEC_RULE_ENGINE=On/' docker-compose.yml
sudo docker compose up -d

# Verificar que el motor volvió a modo bloqueo (debe mostrar: SecRuleEngine On)
sudo docker exec coop-waf grep "SecRuleEngine" /etc/modsecurity.d/modsecurity.conf
```

---

## 1. Batería de Pruebas Ofensivas desde Kali Linux (`192.168.211.129`)

Todas las pruebas se ejecutaron desde el segmento externo no confiable (`VMnet8`) apuntando hacia la interfaz WAN del NGFW FortiGate (`https://192.168.211.130`), atravesando la traducción Virtual IP (`443` -> `8443`) hasta el WAF ModSecurity v3.

### 1.1. Prueba de Conectividad y Tráfico Legítimo (Línea Base)
Verifica que el portal transaccional opere sin falsos positivos bajo `PARANOIA=2` y que el perímetro FortiGate exponga únicamente el puerto cifrado `443/tcp`:

```bash
# Petición legítima al portal (debe devolver HTTP/2 200)
curl -k -I "https://192.168.211.130/"

# Reconocimiento de puertos y certificado SSL en el VIP del FortiGate
nmap -sV -p 80,443,22 192.168.211.130
```
- **Resultado esperado:** `curl` responde `HTTP/2 200` con las cabeceras `Strict-Transport-Security` y `Content-Security-Policy`; `nmap` confirma puertos `22/tcp` y `80/tcp` filtrados y `443/tcp` abierto con el certificado `CN=portal.coopistmena.pa`.

### 1.2. Ataque SQLi en Login — Parche Virtual `100501` (SIEM Regla `100202` Nivel 10)
Simula un intento de evasión de autenticación (*Authentication Bypass*) sobre el endpoint de inicio de sesión de socios:

```bash
curl -k -i -X POST "https://192.168.211.130/rest/user/login" \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@coopistmena.pa'\'' OR 1=1--","password":"123"}'
```
- **Resultado esperado:** Interceptado por la regla personalizada `100501` (`PARCHE VIRTUAL COOP-01`) con **`HTTP/2 403 Forbidden`**, generando en Wazuh la alerta **`100202` (Nivel 10 — Severidad Alta, MITRE `T1190`)**.

### 1.3. Ataque SQLi en Buscador y `SQLMap` — Parche Virtual `100502` (SIEM Regla `100202` Nivel 10)
Evalúa la protección del endpoint de búsqueda frente a inyección SQL manual (`UNION SELECT`) y explotación automatizada con `SQLMap`:

```bash
 # Inyección manual UNION SELECT (debe devolver HTTP/2 403)
curl -k -I "https://192.168.211.130/rest/products/search?q=1'%20UNION%20SELECT%201,2,3--"

# Prueba automatizada con SQLMap (debe detectar bloqueo 403 inmediato)
sqlmap -u "https://192.168.211.130/rest/products/search?q=apple" --batch --level=2 --risk=1 --dbs
```
- **Resultado esperado:** Bloqueado por la regla personalizada `100502` (`PARCHE VIRTUAL COOP-02`) con **`HTTP/2 403 Forbidden`**, impidiendo la enumeración de la base de datos y disparando en Wazuh la alerta **`100202` (Nivel 10 — Severidad Alta, MITRE `T1190`)**.

### 1.4. Ataques XSS y Path Traversal — OWASP CRS (SIEM Regla `100201` Nivel 7)
Valida la detección de cargas útiles de *Cross-Site Scripting* reflejado e inclusión de archivos locales mediante el conjunto de reglas OWASP CRS (`PARANOIA=2`):

```bash
# Cross-Site Scripting (XSS)
curl -k -I "https://192.168.211.130/rest/products/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E"

# Path Traversal / Local File Inclusion
curl -k -I "https://192.168.211.130/ftp?file=../../../../etc/passwd"
```
- **Resultado esperado:** Ambas peticiones son bloqueadas por las reglas nativas OWASP CRS (`941xxx` y `930xxx`) con **`HTTP/2 403 Forbidden`**, disparando en Wazuh la alerta **`100201` (Nivel 7 — Severidad Media)**.

### 1.5. Prueba de Rate Limiting (`HTTP 429`) y Ráfaga Crítica (SIEM Regla `100203` Nivel 13)
Verifica la limitación de tasa en Nginx ante ráfagas concurrentes sobre la API y la correlación por frecuencia en Wazuh cuando una misma IP acumula 5 o más bloqueos en menos de 30 segundos:

```bash
# Ráfaga concurrente para validar Rate Limiting en Nginx (mezcla de 200 y 429)
seq 1 35 | xargs -P 10 -I {} curl -k -s -o /dev/null -w "%{http_code}\n" "https://192.168.211.130/api/Products" | sort | uniq -c

# Ráfaga maliciosa (>= 5 bloqueos en 30s) para disparar la correlación crítica 100203 en Wazuh
for i in {1..7}; do curl -k -s -o /dev/null "https://192.168.211.130/rest/products/search?q=admin'--"; done
```
- **Resultado esperado:** La primera prueba devuelve una combinación de **`HTTP 200`** y **`HTTP 429 Too Many Requests`**; la segunda ráfaga dispara en Wazuh la alerta **`100203` (Nivel 13 — Severidad Crítica, MITRE `T1110`)**.

- ---

## 2. Matriz Comparativa de Resultados (WAF Desactivado vs. WAF Activo)

| Vector de Ataque | Endpoint / Objetivo | WAF Desactivado (`Off`) | WAF Activo (`PARANOIA=2` + Parches) | Alerta Wazuh SIEM |
| :--- | :--- | :--- | :--- | :--- |
| **Tráfico Legítimo** | `GET /` | `HTTP/2 200 OK` | `HTTP/2 200 OK` (Sin falsos positivos) | Sin alerta |
| **SQLi Auth Bypass** | `POST /rest/user/login` | `HTTP 200` (Token JWT emitido) | `HTTP/2 403 Forbidden` (Regla `100501`) | ID `100202` (Nivel 10 - Alta) |
| **SQLi Unión / Dump** | `GET /rest/products/search?q=` | `HTTP 200` (Volcado tabla `Users`) | `HTTP/2 403 Forbidden` (Regla `100502`) | ID `100202` (Nivel 10 - Alta) |
| **Cross-Site Scripting** | `GET /rest/products/search?q=<script>` | `HTTP 200` (Payload reflejado) | `HTTP/2 403 Forbidden` (OWASP CRS) | ID `100201` (Nivel 7 - Media) |
| **Path Traversal / LFI** | `GET /ftp?file=../../../../etc/passwd` | Exposición de rutas internas | `HTTP/2 403 Forbidden` (OWASP CRS) | ID `100201` (Nivel 7 - Media) |
| **Flood API / Rate Limit** | `GET /api/Products` (35 req/ráfaga) | `35 x HTTP 200` | `26 x HTTP 200` / `9 x HTTP 429` | Control Nginx `limit_req` |
| **Ráfaga Sostenida (`>=5/30s`)** | `GET /rest/products/search` (7 req) | `7 x HTTP 200` | `7 x HTTP/2 403 Forbidden` | ID `100203` (Nivel 13 - Crítica) |

---

## 3. Preservación Forense Volátil (RFC 3227) y Empaquetado Offline

Para garantizar la cadena de custodia sin apagar las máquinas virtuales tras el simulacro de incidente, se recolectaron artefactos volátiles y se sellaron con **SHA-256**:

```bash
mkdir -p ~/istmo-soc/forense
date -u > ~/istmo-soc/forense/ubuntu_volatil.txt
ss -tulnp >> ~/istmo-soc/forense/ubuntu_volatil.txt
ps auxf >> ~/istmo-soc/forense/ubuntu_volatil.txt
cp ~/istmo-soc/coop-waf/logs/audit.log ~/istmo-soc/forense/waf_audit_evidencia.log
sha256sum ~/istmo-soc/forense/* | tee ~/istmo-soc/forense/hashes_ubuntu_sha256.txt
```

Adicionalmente, las imágenes Docker del WAF y del portal se empaquetaron para despliegue sin conexión a Internet:

```bash
sudo docker save -o ~/istmo-soc/offline-images/coop-waf-portal.tar owasp/modsecurity-crs:nginx bkimminich/juice-shop:latest
```

![Evidencia Validación Red Team y Wazuh](assets/05-validacion-kali-wazuh.png)
