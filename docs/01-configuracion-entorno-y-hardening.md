[01-configuracion-entorno-y-hardening.MD](https://github.com/user-attachments/files/35761909/01-configuracion-entorno-y-hardening.MD)
# Fase 1: Configuración del Entorno Híbrido y Hardening CIS

[⬅️ Volver al README principal](../README.md) | [Siguiente: Fase 2 — Perímetro NGFW FortiGate ➡️](02-perimetro-ngfw-fortigate.md)

---

## 1. Arquitectura de Redes en VMware Workstation Pro

Para evitar una red plana y aislar los servicios críticos de la **Cooperativa Istmeña de Ahorro**, se definieron dos segmentos virtuales independientes:

- **`VMnet8` (NAT / Simulación WAN):** Representa el segmento externo no confiable (Internet). Aquí residen la estación atacante **Kali Linux** (`192.168.211.129`) y la interfaz externa `port1` del **FortiGate VM** (`192.168.211.130`).
- **`VMnet2` (`10.10.10.0/24` — LAN / Red Interna Protegida):** Segmento aislado donde opera la interfaz interna `port2` del FortiGate (`10.10.10.1`), el servidor Linux anfitrión de contenedores **Ubuntu 24.04.5 LTS** (`10.10.10.20`) y el servidor corporativo **Windows Server 2022** (`10.10.10.30`).

---

## 2. Configuración de Red en Ubuntu Server (`lortcloud`)

Configuración estática mediante Netplan (`/etc/netplan/50-cloud-init.yaml`) apuntando al FortiGate como puerta de enlace predeterminada:

```yaml
network:
  version: 2
  ethernets:
    ens33:
      dhcp4: false
      addresses:
        - 10.10.10.20/24
      routes:
        - to: default
          via: 10.10.10.1
      nameservers:
        addresses: [8.8.8.8, 1.1.1.1]
```

Aplicación y verificación:
```bash
sudo netplan apply
ip -br a && ip route
```

---

## 3. Hardening CIS de los Sistemas Base (Antes vs. Después)

Siguiendo el principio de **"Asegurar al Defensor"**, se ejecutó una auditoría de postura sobre los sistemas operativos subyacentes antes de exponer servicios:

### 3.1. Bastionado en Ubuntu 24.04.5 LTS (`Lynis` + CIS)
1. **Auditoría inicial (Línea Base):** Ejecución de `sudo lynis audit system` obteniendo un *Hardening Index* inicial de **65**.
2. **Controles aplicados:**
   - Endurecimiento de SSH (`/etc/ssh/sshd_config`): deshabilitación de acceso directo como root (`PermitRootLogin no`), límite de intentos (`MaxAuthTries 3`) y cierre de sesiones inactivas.
   - Instalación de banners legales (`/etc/issue` y `/etc/issue.net`).
   - Activación de actualizaciones automáticas de seguridad (`unattended-upgrades`) y restricción de permisos en archivos críticos (`/etc/shadow`, `/etc/crontab`).
   - Endurecimiento de parámetros de red en `sysctl` (protección contra *IP Spoofing* y redirecciones ICMP).
3. **Auditoría posterior:** Incremento del *Hardening Index* en Lynis de **65 $\rightarrow$ 67** y mejora en las métricas de **Wazuh SCA** (*Security Configuration Assessment*).

### 3.2. Bastionado en Windows Server 2022 (`WIN-338GMM9KH4Q`)
Ejecución de controles de endurecimiento mediante PowerShell:
```powershell
# Deshabilitar protocolo obsoleto SMBv1
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force

# Exigir firma digital en comunicaciones SMB
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force

# Habilitar auditoría avanzada de creación de procesos e inicios de sesión
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

![Evidencia Hardening y Entorno](assets/01-hardening-entorno.png)
*(Nota: Coloque la captura correspondiente en `docs/assets/01-hardening-entorno.png`)*
