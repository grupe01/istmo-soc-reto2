# Fase 4: Observabilidad SIEM (Wazuh v4.9.0) e Inventario ITAM (GLPI)

[<- Anterior: Fase 3 — Despliegue Docker WAF](03-despliegue-docker-waf-modsecurity.md) | [Siguiente: Fase 5 — Validación Red Team y Forense ->](05-validacion-redteam-y-excelencia.md)

---

## 1. Clúster SIEM/XDR Wazuh v4.9.0 en Docker

El clúster de Wazuh (`single-node`) se desplegó en Ubuntu (`10.10.10.20`) optimizando el consumo de memoria RAM (~1.32 GiB en total) para operar junto con el WAF y GLPI:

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

## 2. Pipeline de Ingesta y Reglas de Correlación ([`wazuh/local_rules.xml`](../wazuh/local_rules.xml))

Los eventos JSON generados por ModSecurity en `/var/log/modsecurity/audit.log` son leídos en tiempo real por `rsyslog` (`/etc/rsyslog.d/30-modsecurity.conf`) y enviados al puerto `514/UDP` del Wazuh Manager. El archivo [`wazuh/local_rules.xml`](../wazuh/local_rules.xml) de este repositorio se carga en el Manager mediante:

```bash
cd ~/istmo-soc-reto2
sudo docker cp wazuh/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t
sudo docker restart single-node-wazuh.manager-1
```

Contenido de las reglas personalizadas por severidad y mapeo MITRE ATT&CK:

```xml
<group name="windows,security,audit_cleared,">
  <rule id="100010" level="12">
    <if_sid>63103, 60122</if_sid>
    <description>ALERTA CRITICA SOC: Borrado de registros de seguridad en Windows Server (Event ID 1102)</description>
    <mitre>
      <id>T1070.001</id>
    </mitre>
  </rule>
</group>

<group name="modsecurity,waf,web_attack,">
  <rule id="100200" level="5">
    <decoded_as>json</decoded_as>
    <field name="transaction.response.http_code">^403$</field>
    <description>WAF ModSecurity: Peticion web bloqueada (HTTP 403) en $(transaction.request.uri)</description>
  </rule>

  <rule id="100201" level="7">
    <if_sid>100200, 81619</if_sid>
    <match>"ruleId":"9</match>
    <description>WAF Severidad MEDIA: Anomalia o escaneo OWASP CRS detectado en $(transaction.request.uri)</description>
  </rule>

  <rule id="100202" level="10">
    <if_sid>100200, 81619</if_sid>
    <match>"ruleId":"10050</match>
    <description>WAF Severidad ALTA: Parche Virtual activado contra ataque dirigido en $(transaction.request.uri)</description>
    <mitre>
      <id>T1190</id>
    </mitre>
  </rule>

  <rule id="100203" level="13" frequency="5" timeframe="30">
    <if_matched_sid>100200</if_matched_sid>
    <same_field>transaction.client_ip</same_field>
    <description>WAF Severidad CRITICA: Ataque web automatizado o fuerza bruta sostenida desde $(transaction.client_ip)</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

---

## 3. Inventario Automatizado ITAM/CMDB ([`glpi/docker-compose.yml`](../glpi/docker-compose.yml))

Para erradicar el *Shadow IT* y mantener visibilidad de hardware y software, se desplegó **GLPI** junto a **MariaDB 10.11** desde `~/istmo-soc-reto2/glpi`:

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

Despliegue y sincronización de agentes (`lortcloud` en Ubuntu y `WIN-338GMM9KH4Q` en Windows Server 2022) hacia `http://10.10.10.20:8080/front/inventory.php`:

```bash
cd ~/istmo-soc-reto2/glpi
sudo docker compose up -d
```

![Evidencia Wazuh y GLPI](assets/04-wazuh-glpi.png)
