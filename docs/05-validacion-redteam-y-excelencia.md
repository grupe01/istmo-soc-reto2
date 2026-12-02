# Fase 5: Validación Red Team, Pruebas Comparativas y Evidencia Forense

[⬅️ Anterior: Fase 4 — SIEM Wazuh e ITAM GLPI](04-observabilidad-siem-wazuh-e-itam-glpi.md) | [🏠 Volver al Inicio](../README.md)

---

## 1. Batería de Pruebas desde Kali Linux (`192.168.211.129`)

Todas las pruebas se ejecutaron atravesando el perímetro real en `https://192.168.211.130/` (FortiGate VIP `443` $\rightarrow$ Ubuntu WAF `8443` $\rightarrow$ Juice Shop `3000`):

### 1.1. Tráfico Legítimo y Reconocimiento Perimetral
```bash
# Acceso legítimo (sin falsos positivos con PARANOIA=2) -> HTTP/2 200
curl -k -I "[https://192.168.211.130/](https://192.168.211.130/)"

# Escaneo de puertos perimetral -> Solo 443/tcp open; 80/tcp y 22/tcp filtered
nmap -sV -p 22,80,443 192.168.211.130
```

### 1.2. Explotación OWASP Top 10 y Parches Virtuales
```bash
# 1. SQLi Bypass en Login (Activa Parche Virtual 100501 -> Wazuh Regla 100203 Nivel 13)
curl -k -i -X POST "[https://192.168.211.130/rest/user/login](https://192.168.211.130/rest/user/login)" \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@coopistmena.pa'\'' OR 1=1--","password":"123"}'

# 2. SQLi UNION SELECT en Buscador (Activa Parche Virtual 100502 -> Wazuh Regla 100203 Nivel 13)
curl -k -I "[https://192.168.211.130/rest/products/search?q=1'%20UNION%20SELECT%201,2,3--](https://192.168.211.130/rest/products/search?q=1'%20UNION%20SELECT%201,2,3--)"

# 3. Cross-Site Scripting (XSS) y Path Traversal (OWASP CRS -> Wazuh Regla 100202 Nivel 10)
curl -k -I "[https://192.168.211.130/rest/products/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E](https://192.168.211.130/rest/products/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E)"
curl -k -I "[https://192.168.211.130/ftp?file=../../../../etc/passwd](https://192.168.211.130/ftp?file=../../../../etc/passwd)"

# 4. Prueba de Rate Limiting en Capa 7 (Wazuh Regla 100201 Nivel 7)
seq 1 35 | xargs -P 10 -I {} curl -k -s -o /dev/null -w "%{http_code}\n" "[https://192.168.211.130/api/Products](https://192.168.211.130/api/Products)" | sort | uniq -c
```

---

## 2. Matriz Comparativa de Resultados (WAF `On` vs. WAF `Off`)

| Vector de Prueba | WAF Desactivado (`Off`) | WAF Activo (`On`) | Regla WAF Activada | Alerta Wazuh SIEM |
| :--- | :---: | :---: | :--- | :--- |
| **Navegación Legítima (`GET /`)** | `HTTP/2 200` | `HTTP/2 200` | Ninguna (0 falsos positivos) | — |
| **SQLi Login (`POST /rest/user/login`)** | `HTTP/2 200` *(Entrega token JWT admin)* | **`HTTP/2 403`** | Parche Virtual **`100501`** | **`100203`** (Nivel 13 - Crítica) |
| **SQLi Buscador (`?q=1' UNION SELECT...`)** | `HTTP/2 200` *(Vulnerable en SQLMap)* | **`HTTP/2 403`** | Parche Virtual **`100502`** | **`100203`** (Nivel 13 - Crítica) |
| **XSS Reflejado (`?q=<script>...`)** | `HTTP/2 200` | **`HTTP/2 403`** | OWASP CRS (`941xxx`) | **`100202`** (Nivel 10 - Alta) |
| **Path Traversal (`?file=../../../../etc/passwd`)** | `HTTP/2 200` | **`HTTP/2 403`** | OWASP CRS (`930xxx`) | **`100202`** (Nivel 10 - Alta) |
| **Ráfaga API (`35 req` concurrentes)** | `35x HTTP/2 200` | **`HTTP/2 429`** *(Bloqueo exceso)* | Nginx `rate_limit.conf` | **`100201`** (Nivel 7 - Media) |
| **Borrado Log Windows (`Clear-EventLog`)** | Registrado localmente | Registrado + Alertado | Windows Security `1102` | **`100010`** (Nivel 12 - `T1070.001`) |

---

## 3. Preservación Forense Volátil (RFC 3227) e Integridad SHA-256

Antes de alterar el estado de los contenedores tras un incidente simulado, se recolectó evidencia volátil en Ubuntu (`10.10.10.20`) sin apagar la máquina virtual, generando hashes criptográficos `SHA-256` para la cadena de custodia:

```bash
mkdir -p ~/istmo-soc/forense
date -u > ~/istmo-soc/forense/timestamp_utc.txt
ps auxf > ~/istmo-soc/forense/procesos_volatiles.txt
ss -tulnp > ~/istmo-soc/forense/sockets_activos.txt
cp ~/istmo-soc/coop-waf/logs/audit.log ~/istmo-soc/forense/waf_audit_evidencia.log
sha256sum ~/istmo-soc/forense/* > ~/istmo-soc/forense/hashes_sha256.txt
```

![Evidencia Pruebas Kali y Alertas Wazuh](assets/05-validacion-kali-wazuh.png)
*(Nota: Coloque la captura correspondiente en `docs/assets/05-validacion-kali-wazuh.png`)*
