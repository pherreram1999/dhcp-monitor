# dhcp-monitor

Monitor TUI en tiempo real para `isc-dhcp-server` en Debian.

Tres pestañas: pools/clases con barra de uso, leases activos/expirados, y peticiones DHCP en vivo con identificación de SO por opciones 60+55.

---

## Requisitos

**Sistema operativo:** Debian 12 / 13 (o derivados — Ubuntu, etc.)

**Servicio DHCP:**
```
apt install isc-dhcp-server
```

**Python 3.10+** (incluido en Debian 12/13)

**Dependencias Python:**
```
apt install python3-pip
pip3 install rich scapy
```

> `scapy` es opcional. Sin ella el sniffer de paquetes no arranca pero el monitor sigue funcionando con journalctl.

**Privilegios:** root — necesario para journalctl y el sniffer UDP/67-68.

---

## Instalación

```bash
git clone <repo> dhcp-monitor
cd dhcp-monitor
pip3 install rich scapy
chmod +x run.sh
```

---

## Uso

```bash
sudo ./run.sh
```

O directamente:

```bash
sudo python3 dhcp_monitor.py
```

### Opciones

| Flag | Descripción | Default |
|------|-------------|---------|
| `--config-path PATH` | Ruta al `dhcpd.conf` | `/etc/dhcp/dhcpd.conf` |
| `--leases-path PATH` | Ruta al archivo de leases | `/var/lib/dhcp/dhcpd.leases` |
| `--iface IFACE` | Interfaz para el sniffer (ej. `eth0`) | todas |
| `--no-sniffer` | Desactiva el sniffer scapy | — |
| `--no-journal` | Desactiva el tail de journalctl | — |
| `--refresh N` | Refrescos por segundo (1–10) | `2.0` |

---

## Teclas

| Tecla | Acción |
|-------|--------|
| `1` / `2` / `3` | Cambiar pestaña |
| `f` | Ciclar filtro de leases (todos / activos / expirados) |
| `p` | Pausar/reanudar actualizaciones |
| `c` | Limpiar lista de eventos |
| `d` | Volcar pestaña activa a fichero `.txt` |
| `q` | Salir |

---

## Pestañas

### 1 · Pools / Clases
Subredes declaradas en `dhcpd.conf`, sus pools, clase DHCP asignada, capacidad, IPs usadas/disponibles y barra de uso. También muestra hosts estáticos (`fixed-address`) y subredes detectadas en leases pero no declaradas en la config.

### 2 · Leases activos
Tabla de todos los leases (o filtrada). Columnas: IP, MAC, hostname, Vendor/OS, estado, inicio, fin y TTL restante con colores (verde › amarillo › rojo).

### 3 · Peticiones
Stream en vivo de DISCOVER / REQUEST / ACK / NAK / REJECTED / OFFER / RELEASE. Fuente: `journalctl -t dhcpd` enriquecida por el sniffer scapy (opción 60 + opción 55). La columna **Vendor / OS** identifica el sistema operativo del cliente:

| Etiqueta | Clientes típicos |
|----------|-----------------|
| `linux` | dhclient, NetworkManager, systemd-networkd, udhcpc |
| `windows` | Windows (requiere triple NetBIOS 44/46/47 + opción 249) |
| `darwin` | macOS, iOS |
| `android` | Android (netd / dhcpcd) |
| `SO desconocido` | Sin señal fiable — no se adivina |

> La clasificación usa primero las firmas exactas de la opción 55 y luego los prefijos de 4 bytes que espejan la clase `unix` del `dhcpd.conf`. Un cliente Linux+GNOME (NetworkManager, prefijo `01:79:21:03`) nunca se confunde con Windows.

---

## Estructura de archivos

```
dhcp-monitor/
├── dhcp_monitor.py   # Aplicación principal
├── run.sh            # Wrapper sudo
└── README.md         # Este archivo
```

Los volcados (`d`) se guardan en el directorio de trabajo como:
```
dhcp-monitor-tab3-peticiones-20260426-224529.txt
```

---

## Notas

- El archivo de leases se monitoriza por `mtime`; los cambios aparecen en ≈1 s.
- El sniffer y journalctl corren en hilos daemon — si se pierde root o scapy falla, el resto del monitor sigue activo.
- El parser de `dhcpd.conf` sigue directivas `include` recursivamente.

---

*Escrito por [Claude](https://claude.ai) (Anthropic) — modelo Sonnet 4.6.*
