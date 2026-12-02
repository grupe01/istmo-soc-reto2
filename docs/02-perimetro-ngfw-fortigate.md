[02-perimetro-ngfw-fortigate.md](https://github.com/user-attachments/files/35762134/02-perimetro-ngfw-fortigate.md)
# Fase 2: Configuración del Perímetro NGFW (FortiGate VM)

[⬅️ Anterior: Fase 1 — Entorno y Hardening](01-configuracion-entorno-y-hardening.md) | [Siguiente: Fase 3 — Despliegue Docker WAF ➡️](03-despliegue-docker-waf-modsecurity.md)

---

## 1. Configuración de Interfaces y Superficie de Gestión

El **FortiGate VM** actúa como primera línea de defensa (Capas 3 y 4) separando `VMnet8` de `VMnet2`:

| Interfaz | Zona / Rol | Modo | Dirección IP | Acceso Administrativo Permitido |
| :--- | :--- | :--- | :--- | :--- |
| **`port1`** | WAN (`VMnet8`) | DHCP | `192.168.211.130/24` | `PING` únicamente (HTTP/HTTPS/SSH bloqueados desde WAN) |
| **`port2`** | LAN (`VMnet2`) | Manual | `10.10.10.1/24` | `HTTPS`, `SSH`, `PING` (solo desde red interna) |

---

## 2. Publicación Segura mediante Virtual IP (Port Forwarding)

Para evitar exponer la dirección IP interna (`10.10.10.20`) ni puertos administrativos de Ubuntu, se creó un objeto **Virtual IP (VIP)** que traduce únicamente peticiones HTTPS externas hacia el puerto seguro del WAF ModSecurity:

- **Nombre del Objeto VIP:** `VIP-WAF-Cooperativa-HTTPS`
- **Interfaz Externa:** `port1` (`192.168.211.130`)
- **IP Mapeada Interna:** `10.10.10.20`
- **Reenvío de Puertos (*Port Forwarding*):** TCP `443` (Externo) $\rightarrow$ TCP `8443` (Interno)

---

## 3. Políticas de Firewall Perimetrales

Las reglas en `Policy & Objects > Firewall Policy` se ordenaron siguiendo el principio de **denegación por defecto**:

1. **`WAN-to-WAF-HTTPS` (ID 2 — `ACCEPT`):**
   - *Origen:* `port1` (`all`) $\rightarrow$ *Destino:* `port2` (`VIP-WAF-Cooperativa-HTTPS`)
   - *Servicio:* `HTTPS` (`443/tcp`) | *NAT:* Deshabilitado (preserva la IP real del cliente para trazabilidad en WAF y SIEM).
2. **`Deny-WAN-HTTP-and-Others` (ID 3 — `DENY`):**
   - *Origen:* `port1` (`all`) $\rightarrow$ *Destino:* `port2` (`all`)
   - *Servicio:* `ALL` (bloquea explícitamente tráfico web sin cifrar en puerto `80/tcp`, SSH `22/tcp` y escaneos no autorizados).
3. **`LAN-to-WAN-Outbound` (ID 1 — `ACCEPT`):**
   - *Origen:* `port2` (`10.10.10.0/24`) $\rightarrow$ *Destino:* `port1` (`all`) con NAT habilitado para actualizaciones de seguridad.

---

## 4. Integración Syslog con Wazuh SIEM

Configuración mediante CLI en FortiGate para reenviar eventos de tráfico y seguridad hacia el colector UDP `514` de Wazuh (`10.10.10.20`):

```text
config log syslogd setting
    set status enable
    set server "10.10.10.20"
    set port 514
    set facility local7
end
```

## 5. Playbook de Contención Perimetral (Respuesta a Incidentes)

Ante la detección de un ataque activo desde Kali Linux (`192.168.211.129`), se demostró la capacidad de aislamiento inmediato creando una política superior (`Block-Attacker-Kali` con acción `DENY`) posicionada por encima de `WAN-to-WAF-HTTPS`, cortando el tráfico antes de alcanzar la Capa 7.

![Evidencia Políticas y VIP FortiGate](assets/02-fortigate-vip-politicas.png)
*(Nota: Coloque la captura correspondiente en `docs/assets/02-fortigate-vip-politicas.png`)*
