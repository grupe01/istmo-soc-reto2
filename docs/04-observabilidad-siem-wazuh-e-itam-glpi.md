[04-observabilidad-siem-wazuh-e-itam-glpi.md](https://github.com/user-attachments/files/35762201/04-observabilidad-siem-wazuh-e-itam-glpi.md)
# Fase 4: Observabilidad SIEM (Wazuh v4.9.0) e Inventario ITAM (GLPI)

[⬅️ Anterior: Fase 3 — Despliegue Docker WAF](03-despliegue-docker-waf-modsecurity.md) | [Siguiente: Fase 5 — Validación Red Team y Forense ➡️](05-validacion-redteam-y-excelencia.md)

---

## 1. Clúster SIEM/XDR Wazuh v4.9.0 en Docker

El clúster de Wazuh (`single-node`) se desplegó en Ubuntu (`10.10.10.20`) optimizando el consumo de memoria RAM (~1.32 GiB en total) mediante `docker-compose.override.yml`:

```yaml
services:
  wazuh.indexer:
    environment:
      - "OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m"
    mem_limit: 1500m
  wazuh.manager:
    mem_limit: 600m
  wazuh.dashboard:
    environment:
      - "NODE_OPTIONS=--max-old-space-size=384"
    mem_limit: 512m
```

---

## 2. Pipeline de Ingesta y Reglas de Correlación (`local_rules.xml`)

Los eventos JSON generados por ModSecurity en `/var/log/modsecurity/audit.log` son leídos en tiempo real por `rsyslog` (`/etc/rsyslog.d/30-modsecurity.conf`) y enviados al puerto `514/UDP` del Wazuh Manager, donde se clasifican por severidad:

```xml
<group name="modsecurity,waf,">
  <rule id="100200" level="3">
    <decoded_as>json</decoded_as>
    <field name="transaction.producer.modsecurity">\.+</field>
    <description>WAF ModSecurity: Evento registrado en portal cooperativa ($(transaction.request.uri))</description>
  </rule>
  <rule id="100201" level="7">
    <if_sid>100200</if_sid>
    <field name="transaction.response.http_code">^429$\vert{}^400$</field>
    <description>WAF ModSecurity [SEVERIDAD MEDIA]: Limite de tasa excedido o peticion anomala desde $(transaction.client_ip)</description>
  </rule>
  <rule id="100202" level="10">
    <if_sid>100200</if_sid>
    <field name="transaction.response.http_code">^403$</field>
    <description>WAF ModSecurity [SEVERIDAD ALTA]: Ataque web bloqueado por OWASP CRS desde $(transaction.client_ip) hacia$(transaction.request.uri)</description>
  </rule>
  <rule id="100203" level="13">
    <if_sid>100202</if_sid>
    <match>PARCHE VIRTUAL COOP</match>
    <description>WAF ModSecurity [SEVERIDAD CRITICA]: Parche Virtual activado contra ataque dirigido desde $(transaction.client_ip)</description>
  </rule>
</group>

<group name="windows,security,audit_cleared,">
  <rule id="100010" level="12">
    <if_sid>63103, 60122</if_sid>
    <description>ALERTA CRITICA SOC: Borrado de registros de seguridad en Windows Server (Event ID 1102)</description>
    <mitre>
      <id>T1070.001</id>
    </mitre>
  </rule>
</group>
```

---

## 3. Inventario Automatizado ITAM/CMDB (`GLPI + MariaDB`)

Para erradicar el *Shadow IT* y mantener visibilidad de hardware y software, se desplegó **GLPI** junto a **MariaDB 10.11** en `glpi/docker-compose.yml`:

```yaml
services:
  glpi-db:
    image: mariadb:10.11
    container_name: glpi-db
    restart: always
    mem_limit: 512m
    environment:
      - MARIADB_ROOT_PASSWORD=RootGlpi2026!
      - MARIADB_DATABASE=glpidb
      - MARIADB_USER=glpiuser
      - MARIADB_PASSWORD=GlpiPass2026!
    volumes:
      - glpi_db_data:/var/lib/mysql

  glpi-app:
    image: diouxx/glpi:latest
    container_name: glpi-app
    restart: always
    mem_limit: 512m
    ports:
      - "8080:80"
    environment:
      - TIMEZONE=America/Panama
    depends_on:
      - glpi-db

volumes:
  glpi_db_data:
```

Ambos servidores (`lortcloud` en Ubuntu y `WIN-338GMM9KH4Q` en Windows Server 2022) reportan automáticamente mediante `glpi-agent` hacia `http://10.10.10.20:8080/front/inventory.php`.

![Evidencia Wazuh y GLPI](assets/04-wazuh-glpi.png)
*(Nota: Coloque la captura correspondiente en `docs/assets/04-wazuh-glpi.png`)*
