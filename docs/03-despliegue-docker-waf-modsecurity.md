[03-despliegue-docker-waf-modsecurity.md](https://github.com/user-attachments/files/35762157/03-despliegue-docker-waf-modsecurity.md)
# Fase 3: Despliegue Docker del WAF ModSecurity v3 y Portal Web

[⬅️ Anterior: Fase 2 — Perímetro NGFW FortiGate](02-perimetro-ngfw-fortigate.md) | [Siguiente: Fase 4 — SIEM Wazuh e ITAM GLPI ➡️](04-observabilidad-siem-wazuh-e-itam-glpi.md)

---

## 1. Arquitectura de Microservicios en `coop-waf`

La aplicación web vulnerable (**OWASP Juice Shop**, contenedor `coop-portal`) **no publica ningún puerto hacia la red host**. Únicamente es accesible a través de la red puente interna `waf_net` desde el contenedor proxy inverso **`coop-waf`** (`owasp/modsecurity-crs:nginx`).

### Definición Declarativa (`coop-waf/docker-compose.yml`)

```yaml
services:
  coop-portal:
    image: bkimminich/juice-shop:latest
    container_name: coop-portal
    restart: always
    mem_limit: 512m
    networks:
      - waf_net

  coop-waf:
    image: owasp/modsecurity-crs:nginx
    container_name: coop-waf
    restart: always
    mem_limit: 384m
    ports:
      - "80:8080"
      - "8443:8443"
    environment:
      - SERVER_NAME=portal.coopistmena.pa
      - BACKEND=http://coop-portal:3000
      - MODSEC_RULE_ENGINE=On
      - PARANOIA=2
      - ANOMALY_INBOUND=5
      - ANOMALY_OUTBOUND=4
      - SSL_CERT_FILE=/etc/nginx/conf/server.crt
      - SSL_CERT_KEY_FILE=/etc/nginx/conf/server.key
      - MODSEC_AUDIT_LOG_FORMAT=JSON
      - MODSEC_AUDIT_LOG=/var/log/modsecurity/audit.log
    volumes:
      - ./certs/cooperativa.crt:/etc/nginx/conf/server.crt:ro
      - ./certs/cooperativa.key:/etc/nginx/conf/server.key:ro
      - ./rules/virtual-patches.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-VIRTUAL-PATCH.conf:ro
      - ./rules/custom-rules.conf:/etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf:ro
      - ./nginx/rate_limit.conf:/etc/nginx/conf.d/rate_limit.conf:ro
      - ./nginx/security_headers.conf:/etc/nginx/templates/includes/cors.conf.template:ro
      - ./logs:/var/log/modsecurity
    depends_on:
      - coop-portal
    networks:
      - waf_net

networks:
  waf_net:
    driver: bridge
```

---

## 2. Controles de Excelencia Implementados en Capa 7

### 2.1. Parches Virtuales (*Virtual Patching* — `rules/virtual-patches.conf`)
Mitigan vulnerabilidades críticas conocidas de OWASP Juice Shop sin alterar una sola línea de código Node.js:

```apache
# Parche Virtual 100501: Bloqueo de Bypass SQLi en autenticación de socios
SecRule REQUEST_URI "@streq /rest/user/login" \
  "id:100501,phase:2,deny,status:403,log,msg:'PARCHE VIRTUAL COOP-01: Intento de SQLi/Bypass en Login de Socios',chain"
  SecRule ARGS|REQUEST_BODY "@rx (?i:(\bor\b\s+1\s*=\s*1|'--|\bunion\b.*\bselect\b))" "t:none"

# Parche Virtual 100502: Bloqueo de extracción SQLi en API de búsqueda
SecRule REQUEST_URI "@beginsWith /rest/products/search" \
  "id:100502,phase:2,deny,status:403,log,msg:'PARCHE VIRTUAL COOP-02: Intento de extraccion SQLi en Buscador',chain"
  SecRule ARGS:q "@rx (?i:(\bunion\b|\bselect\b|\bsqlite_master\b|'))" "t:none"
```

### 2.2. Afinamiento `PARANOIA=2` y Exclusión de Falsos Positivos (`rules/custom-rules.conf`)
Al elevar el motor OWASP CRS a **`PARANOIA=2`**, se excluyeron selectivamente reglas que generaban falsos positivos sobre tráfico legítimo de APIs REST y navegación por IP:

```apache
SecRuleRemoveById 920350
SecRuleRemoveById 920420
SecRuleUpdateTargetById 942430 "!ARGS:comment"
SecRuleUpdateTargetById 942431 "!ARGS:comment"
```

### 2.3. Cabeceras de Seguridad HTTP y Rate Limiting (`nginx/`)
- **Cabeceras forzadas:** `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Frame-Options: SAMEORIGIN` y `X-Content-Type-Options: nosniff`.
- **Rate Limiting:** Limitación de tasa en Nginx (`limit_req_zone` a `10r/s` con ráfaga controlada), devolviendo **`HTTP 429 Too Many Requests`** ante automatizaciones agresivas o fuerza bruta.

---

## 3. Procedimiento de Prueba Comparativa (WAF Activo vs. Desactivado)

Para evidenciar el impacto del WAF durante la defensa en vivo, se alterna el motor `MODSEC_RULE_ENGINE`:

```bash
# 1. Desactivar reglas de bloqueo (modo pasivo para prueba de explotación)
cd ~/istmo-soc/coop-waf
sed -i 's/MODSEC_RULE_ENGINE=On/MODSEC_RULE_ENGINE=Off/' docker-compose.yml
sudo docker compose up -d

# 2. Reactivar reglas de bloqueo inmediatamente tras la prueba
sed -i 's/MODSEC_RULE_ENGINE=Off/MODSEC_RULE_ENGINE=On/' docker-compose.yml
sudo docker compose up -d
```

![Evidencia Docker WAF y TLS](assets/03-waf-docker-tls.png)
*(Nota: Coloque la captura correspondiente en `docs/assets/03-waf-docker-tls.png`)*
