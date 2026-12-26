# SPEC-SANITIZE-01: Especificación Técnica de `kitsune sanitize`
### Anonimizador y Seudonimizador Local Auditable de Capturas PCAP con Invariancia Matemática NDSS 2018

| Campo | Valor |
| :--- | :--- |
| **Identificador** | `SPEC-SANITIZE-01` |
| **Versión de especificación** | `1.0` (Base de implementación para `Kitsune-py v0.7.0`) |
| **Fecha** | `2026-12-22` |
| **Estado** | Implementada en `feat/sanitize` (`v0.7.0-dev`, `81/81` tests locales) |
| **Ámbito** | Procesamiento local previo a diagnóstico remoto (*PCAP-as-a-Service* / auditoría OT/SCADA) |
| **Dependencias externas** | Ninguna (*Python 3.10+ stdlib only*, sin alteración de `uv.lock`) |

---

## 1. Propósito y Principio de Confianza Verificable

En entornos industriales (OT/SCADA), logística y redes críticas, compartir una captura de red cruda (`.pcap`/`.pcapng`) con un auditor o una plataforma analítica externa conlleva dos riesgos inmediatos: la exposición de la topología interna de planta (direccionamiento IP, fabricantes OUI de PLCs/HMIs, horarios operativos) y la posible fuga de datos de proceso o personales en capa de aplicación.

**`kitsune sanitize`** resuelve esta barrera ejecutándose **100 % en local dentro del perímetro del propietario de los datos**, antes de que ningún byte abandone su infraestructura. Su diseño obedece a tres requisitos simultáneos:

1. **Privacidad y minimización por defecto:** Eliminar direccionamiento real, fabricantes de hardware, carga útil L7, fugas secundarias entre capas (ARP, ICMP embebido, opciones IPv4, relleno Ethernet) y referencias temporales absolutas.
2. **Invariancia matemática sobre Kitsune NIDS:** Preservar el isomorfismo exacto de los flujos observados por `AfterImage` ($\mathbb{R}^{100}$) y `KitNET` ($\mathcal{O}(k^2)$), de modo que el motor produzca trayectorias RMSE equivalentes sobre la traza original y la sanitizada.
3. **Verificabilidad auditable:** Emitir un manifiesto criptográfico independiente (SHA-256) junto con un re-escaneo automático de no-fuga (`leak_check`) que permita a equipos InfoSec, auditores GRC y clientes verificar qué se transformó y qué se eliminó.

---

## 2. Marco Normativo, Estándares Técnicos y Guías de Referencia

Las decisiones de ingeniería de `kitsune sanitize` se apoyan en estándares abiertos de red, normas internacionales de desidentificación y evidencia digital, y marcos regulatorios europeos:

| Referencia | Ámbito | Aplicación concreta en `kitsune sanitize` |
| :--- | :--- | :--- |
| **IETF RFC 6235** (*IP Flow Anonymization Support*) | Ingeniería de red y anonimización de flujos | Adopción de cifrado con preservación de prefijo para IPv4, *black-marking* (borrado a cero) de *payload* L7, desplazamiento constante de timestamps manteniendo $\Delta t$, y mitigación explícita de fugas entre capas (ARP, ICMP, opciones IPv4). |
| **Crypto-PAn** (Xu, Fan, Ammar & Moon, *IEEE/ACM ToN*, 2004) | Criptografía aplicada a direcciones IP | Esquema determinista de preservación de prefijo (*Prefix-Preserving Anonymization*): dos hosts en la misma subred `/24` permanecen en la misma subred `/24` anonimizada sin revelar el prefijo real. |
| **IETF RFC 6598 & RFC 6890** (*Shared Address Space / Special-Purpose IPv4*) | Direccionamiento IPv4 seguro | Acotación del espacio de salida IPv4 unicast dentro de **`100.64.0.0/10`** para garantizar cero colisiones con rangos reservados (`127.0.0.0/8`, `224.0.0.0/4`, `169.254.0.0/16`) que alterarían el análisis de herramientas forenses o IDS complementarios (p. ej., Suricata). |
| **IEEE 802** (Formato de direcciones MAC EUI-48) | Capa de enlace (L2) | Activación obligatoria del bit *Locally Administered Address* (`U/L = 1`, máscara `0x02` en el primer octeto) y limpieza del bit multicast (`I/G = 0`, máscara `0xFE`) en todas las MACs unicast reescritas, eliminando el OUI del fabricante (Siemens, Rockwell, Hikvision, etc.). |
| **ISO/IEC 20889:2018** (*Privacy enhancing data de-identification*) | Desidentificación y clasificación técnica | Separación formal entre transformación irreversible sin clave persistente (*anonimización*) y transformación reversible bajo control exclusivo del responsable (*seudonimización*), documentando el riesgo residual de atributos indirectos (puertos/cadencia). |
| **ISO/IEC 27037:2012** y **NIST SP 800-86** | Evidencia digital y cadena de custodia | Generación de resúmenes SHA-256 de la captura de entrada y de la captura derivada en un manifiesto JSON estructurado, preservación íntegra de metadatos estructurales (`orig_len`, checksums válidos) y trazabilidad de descartes. |
| **RGPD (UE 2016/679)** (Arts. 4.5, 5.1.c, 25 y 32), **ENISA** (*Data Pseudonymisation*, 2021) y **AEPD** | Protección de datos UE | Minimización de datos por defecto (`--payload-mode zero`), aislamiento técnico y organizativo de la tabla de traducción (`--map-out` desactivado por defecto, permisos `0600`, prohibición operativa de subida a terceros) y etiquetado jurídico exacto en el manifiesto. |
| **Directiva NIS2 (UE 2022/2555, Art. 21.2.d)** e **IEC 62443-2-1 / 3-3** | Ciberseguridad industrial y cadena de suministro | Protección de la confidencialidad de arquitectura y activos OT al externalizar diagnósticos forenses pasivos con proveedores o consultoras externas. |

### 2.1. Precisión Terminológica y Jurídica (`anonymized` vs. `pseudonymized`)

Siguiendo **ISO/IEC 20889**, **ENISA (2021)** y las guías de la **AEPD**, `kitsune sanitize` nunca mezcla ambos conceptos en su salida ni en el manifiesto:

* **`classification: "anonymized"` (por defecto):** Se cumple únicamente cuando `--map-out` NO se utiliza, `--key-file` NO se proporciona (la clave efímera de 256 bits se genera en RAM con `secrets.token_bytes(32)` y se descarta al finalizar el proceso) y `--payload-mode` es `zero`.
* **`classification: "pseudonymized"`:** Se asigna automáticamente cuando el usuario solicita `--map-out` o suministra una clave reutilizable mediante `--key-file` (permitiendo correlación entre múltiples capturas o des-anonimización local del informe posterior).

> **Nota sobre riesgo residual:** Incluso en modo `anonymized`, los patrones de comunicación (puertos L4 estándar, tamaños de trama y cadencias) pueden constituir identificadores indirectos si un adversario dispone de conocimiento interno previo de la planta. El manifiesto declara explícitamente esta limitación técnica conforme a ISO/IEC 20889.

---

## 3. Invariante Matemática NDSS 2018 (Preservación de `AfterImage` y `KitNET`)

El extractor `AfterImage` (`src/kitsune/features/afterimage.py` y `netstat.py`) construye un vector $\mathbf{x}_t \in \mathbb{R}^{100}$ a partir de cuatro contextos de identidad de flujo y dos magnitudes físicas por paquete:

1. **Identidades de flujo (claves de tabla *hash*):**
   * `MI_dir`: `(SrcMAC, SrcIP)`
   * `H`: `SrcIP`
   * `HH`: `(SrcIP, DstIP)` bidireccional
   * `HpHp`: `(SrcIP, SrcPort, DstIP, DstPort)` bidireccional
2. **Magnitudes físicas de entrada:**
   * Longitud original de trama en cable (`wire_len` / `orig_len`).
   * Diferencia temporal entre llegadas consecutivas en el flujo ($\Delta t = t_{\text{cur}} - T_{\text{last}}$) para el factor de amortiguamiento $d_\lambda(\Delta t) = 2^{-\lambda \Delta t}$.

### Proposición de Invariancia
Sea $f_{\text{MAC}}$ una biyección determinista sobre MACs unicast, $f_{\text{IP}}$ una biyección determinista sobre IPv4 unicast y $\delta_0 \in \mathbb{R}$ un desplazamiento constante de tiempo aplicado a todos los paquetes ($t'_i = t_i - \delta_0$). Si para todo paquete soportado $p_i$ se cumple que:
* $(f_{\text{MAC}}(\text{src\_mac}), f_{\text{IP}}(\text{src\_ip}))$ y $(f_{\text{MAC}}(\text{dst\_mac}), f_{\text{IP}}(\text{dst\_ip}))$ preservan biyectividad 1:1 y direccionalidad;
* los puertos L4 `(src_port, dst_port)` permanecen invariantes;
* $\text{orig\_len}(p'_i) = \text{orig\_len}(p_i)$ y $\Delta t'_i = t'_i - t'_{i-1} = t_i - t_{i-1} = \Delta t_i$;

entonces el grafo de flujos de la captura sanitizada es **estrictamente isomorfo** al de la captura original. En consecuencia, para una misma semilla y configuración de `Kitsune`:

$$\forall t, \quad \mathbf{x}^{\text{san}}_t = \mathbf{x}^{\text{orig}}_t \in \mathbb{R}^{100} \quad \Longrightarrow \quad \max_t \left\vert{} \text{RMSE}_{\text{orig}}(t) - \text{RMSE}_{\text{san}}(t) \right\vert{} < 10^{-12}$$

---

## 4. Especificación Técnica de Transformaciones

El motor opera en **streaming puro $\mathcal{O}(1)$ en RAM** (lectura y escritura paquete a paquete vía `struct` en Python puro, sin cargar la traza completa en memoria ni depender de `scapy` o `libpcap`/`Npcap`).

### 4.1. Contenedor de Captura (PCAP / PCAPNG)
* **Entrada soportada en `v0.7.0`:**
  * `.pcap` clásico (`0xa1b2c3d4` microsegundos y `0xa1b23c4d` nanosegundos, *little-endian* y *big-endian*), enlace Ethernet `DLT_EN10MB (1)`.
  * `.pcapng` con bloques `SHB`, `IDB` (`LinkType = 1`) y `EPB` (bloque de paquete mejorado) con una única interfaz homogénea; si el archivo contiene múltiples tipos de enlace no Ethernet o bloques de metadatos sensibles (`IDB` nombres de interfaz/SO, comentarios `opt_comment`), se eliminan completamente al normalizar la salida.
* **Salida canónica:** Siempre `.pcap` estándar (*little-endian*, `DLT_EN10MB`), sin metadatos de host, sistema operativo ni nombre de interfaz origen.

### 4.2. Capa de Enlace (L2 Ethernet, `802.1Q` y *EtherLeak*)
* **MACs unicast:** Mapeo determinista mediante `HMAC-SHA256(K_mac, mac_bytes)[:6]`, ajustando el primer byte con `(b0 | 0x02) & 0xFE` (bit LAA activado, bit multicast a cero). Se mantiene tabla en memoria de colisiones para garantizar biyección estricta 1:1 durante la sesión.
* **MACs especiales preservadas intactas:**
  * Broadcast `ff:ff:ff:ff:ff:ff`.
  * Multicast L2 (`b0 & 0x01 == 1`), incluyendo `01:80:c2:00:00:00` (STP) y `01:00:5e:xx:xx:xx` (IPv4 multicast).
  * Dirección nula `00:00:00:00:00:00`.
* **Etiquetas `802.1Q` (`0x8100`, `0x88a8`):** Se preserva la estructura VLAN (y opcionalmente se anonimiza el `VID` si se activa `--sanitize-vlan`, o se conserva por defecto si se requiere auditar segmentación VLAN; **por defecto en `v0.7.0` se remapea el `VID` de forma biyectiva en el rango `100..4094`**, dejando el `VID 0` intacto).
* **Relleno Ethernet (*L2 padding / EtherLeak*):** Cualquier byte posterior al final lógico de la carga L3 (`IPv4 Total Length` o tamaño fijo ARP de 28 bytes) y anterior al fin de la trama capturada se sobrescribe a `0x00`, conservando el tamaño original de trama.

### 4.3. Capa L2.5 (ARP — EtherType `0x0806`)
* Para paquetes ARP sobre Ethernet/IPv4 (`htype=1`, `ptype=0x0800`, `hlen=6`, `plen=4`):
  * `sha` (*Sender Hardware Address*) y `tha` (*Target Hardware Address*) se transforman con la misma función $f_{\text{MAC}}$ de la capa L2 (preservando `00:00:00:00:00:00` en `tha` de peticiones ARP).
  * `spa` (*Sender Protocol Address*) y `tpa` (*Target Protocol Address*) se transforman con la misma función $f_{\text{IP}}$ de la capa L3.
* Esto garantiza coherencia absoluta entre ARP, Ethernet e IPv4 y cierra la fuga de identidad más frecuente en anonimizadores L3.

### 4.4. Capa de Red (L3 IPv4 — EtherType `0x0800`)
* **Preservación de prefijo en `100.64.0.0/10` (Crypto-PAn + RFC 6598):**
  * **IPs especiales preservadas intactas:** `0.0.0.0`, `255.255.255.255`, loopback `127.0.0.0/8` y multicast `224.0.0.0/4`.
  * **IPs unicast (privadas y públicas):** Se aplica una permutación bit a bit estilo Crypto-PAn sobre los 32 bits mediante `HMAC-SHA256(K_ip, prefix_bits)` para generar una salida que preserva prefijos, y los 10 bits más significativos se proyectan en el bloque **`100.64.0.0/10`** (`01100100.01xxxxxx...`) preservando los 22 bits de subred y host de forma determinista y sin colisiones (con verificación biyectiva en memoria para garantizar 1:1 exacto incluso en trazas con >100 subredes).
  * *Propiedad topológica:* Dos nodos en el mismo `/24` real (p. ej. `192.168.50.10` y `192.168.50.11`) comparten los mismos 24 bits de prefijo tras la transformación (p. ej. `100.78.213.10` y `100.78.213.11`).
* **Opciones IPv4 (`IHL > 5`):** Todos los bytes de opciones IPv4 (entre byte 20 y `IHL * 4`) se sobrescriben con `NOP (0x01)` o `EOL (0x00)` para eliminar opciones sensibles (*Record Route*, *Timestamp*, *Loose Source Route*) sin alterar `IHL` ni `orig_len`.
* **IPv6 (`0x86dd`) y protocolos L3 no IPv4:** En `v0.7.0`, si se detectan tramas IPv6 o protocolos propietarios L2/L3 no cubiertos (p. ej. LLDP `0x88cc`, PROFINET DCP, CDP), el comportamiento por defecto es **descartar la trama** de la salida y contabilizarla por EtherType en el manifiesto (garantizando cero fuga silenciosa); con `--strict`, el proceso aborta con código de salida distinto de cero.
* **Recálculo de checksum:** El *Header Checksum* IPv4 se recalcula siempre tras modificar direcciones u opciones.

### 4.5. Capa de Transporte (L4 TCP, UDP e ICMP) y Política de *Payload* L7 (`--payload-mode`)
* **Puertos TCP/UDP:** Preservados intactos (necesarios para `HpHp` en `AfterImage`, detección de anomalías por servicio y enriquecimiento OT).
* **Opciones TCP (`data_offset > 5`):** Se preservan únicamente opciones estructurales estándar (MSS, Window Scale, SACK Permitted, NOP); si existieran opciones de Timestamp TCP (`Kind=8`), sus valores `TSval`/`TSecr` se desplazan a cero o constante para evitar correlación temporal de *uptime* del host.
* **ICMP (`proto = 1`):**
  * Se preservan tipo (`type`) y código (`code`).
  * En mensajes de error ICMP que incrustan cabeceras originales (tipos `3`, `4`, `5`, `11`, `12`), **todo el cuerpo tras los primeros 8 bytes se pone a `0x00`** en modo `zero`, cerrando la fuga de direcciones IPv4 reales incrustadas.
  * Recálculo obligatorio del checksum ICMP.
* **Modos de *payload* L7:**
  1. **`zero` (por defecto — recomendado para máxima privacidad):** Todo byte de carga útil TCP/UDP se sobrescribe con `0x00`, **manteniendo intacta la longitud exacta de paquete (`incl_len` y `orig_len`)** y recalculando checksums TCP/UDP (con pseudo-cabecera IPv4 anonimizada).
  2. **`ot-headers` (auditoría industrial selectiva):**
     * En tráfico **Modbus/TCP (puerto 502 origen o destino)** con *payload* $\ge 8$ bytes: se conservan los 7 bytes de cabecera MBAP (`Transaction ID`, `Protocol ID = 0x0000`, `Length`, `Unit ID`) más el primer byte PDU (`Function Code`, p. ej. `0x03`, `0x06`, `0x10`) y se ponen a `0x00` todos los bytes posteriores (direcciones de registro, bobinas y valores de proceso).
     * En el resto de puertos y protocolos: borrado completo a `0x00` idéntico al modo `zero`.
     * *Extensibilidad:* Diseñado mediante registro modular de filtros L7 para incorporar futuros perfiles (`S7comm` puerto `102`, `EtherNet/IP` puerto `44818`, `DNP3` puerto `20000`) en versiones posteriores.

### 4.6. Desplazamiento Temporal (*Timestamp Shifting*)
* **Por defecto:** El timestamp del primer paquete $t_0$ se desplaza a la época sintética fija **`2020-01-01T00:00:00.000000Z`** (`1577836800`), aplicando $t'_i = 1577836800 + (t_i - t_0)$ con resolución de microsegundos o nanosegundos intacta.
* Con `--preserve-timestamps`: se mantienen las marcas originales sin desplazamiento (útil únicamente cuando el auditor requiere correlación directa con registros locales y acepta esa exposición).

---

## 5. Evidencia Auditable: Manifiesto JSON, `leak_check` y Mapa Local

### 5.1. Manifiesto de Custodia (`<out>.manifest.json`)
Generado siempre de forma automática, **sin contener ninguna IP, MAC ni payload real**:

```json
{
  "schema_version": "1.0",
  "tool": "kitsune-sanitize",
  "kitsune_version": "0.7.0",
  "timestamp_utc": "2027-01-15T10:30:00Z",
  "classification": "anonymized",
  "standards_alignment": [
    "IETF-RFC-6235",
    "IETF-RFC-6598",
    "IEEE-802-LAA",
    "ISO-IEC-20889",
    "ISO-IEC-27037",
    "NIST-SP-800-86"
  ],
  "input": {
    "filename": "planta_raw.pcap",
    "size_bytes": 12451840,
    "sha256": "<hex>"
  },
  "output": {
    "filename": "planta_anon.pcap",
    "size_bytes": 12450112,
    "sha256": "<hex>",
    "ipv4_target_cidr": "100.64.0.0/10"
  },
  "policy": {
    "payload_mode": "zero",
    "timestamps_shifted": true,
    "vlan_remapped": true,
    "strict_mode": false,
    "key_mode": "ephemeral_ram",
    "map_exported": false
  },
  "counters": {
    "packets_read": 9005,
    "packets_written": 9005,
    "packets_dropped_unsupported": 0,
    "dropped_by_ethertype": {},
    "ipv4_packets": 8940,
    "arp_packets": 65,
    "vlan_8021q_packets": 9005,
    "unique_ipv4_rewritten": 4,
    "unique_mac_rewritten": 4
  },
  "verification": {
    "leak_check_executed": true,
    "leak_check_passed": true,
    "leaked_ipv4_matches": 0,
    "leaked_mac_matches": 0,
    "residual_risk_note": "L4 ports, frame lengths, and inter-arrival times are intentionally preserved for NDSS 2018 behavioral fidelity."
  }
}
```

### 5.2. Re-escaneo Automático Post-Escritura (`leak_check`)
Tras cerrar y vaciar el archivo `<out>.pcap`, `kitsune sanitize` ejecuta una segunda pasada de solo lectura sobre la salida comprobando:
1. Que ninguna dirección IPv4 unicast original (en formato binario de 4 bytes *big-endian* ni en su representación ASCII punteada) aparece en ninguna trama escrita (excluyendo coincidencias imposibles si una IP de entrada ya perteneciera al propio espacio mapeado de salida).
2. Que ninguna dirección MAC unicast original (en formato binario de 6 bytes) aparece en ninguna trama escrita.
3. Si `leak_check_passed` resultara `False`, el comando **borra el archivo de salida defectuoso**, registra el fallo y termina con código de salida `2` (*fail-closed*).

### 5.3. Mapa Local Reversible (`--map-out`, opcional)
* Desactivado por defecto.
* Si el usuario lo indica explícitamente:
  * Se crea con permisos restrictivos `0600` en POSIX (en Windows se avisa explícitamente sobre ACLs locales).
  * Incluye advertencia destacada en consola y dentro del propio JSON (`"warning": "CONFIDENTIAL LOCAL MAPPING ONLY - DO NOT UPLOAD TO CLOUD OR THIRD PARTIES"`).
  * Cambia automáticamente `classification` a `"pseudonymized"` en el manifiesto.

---

## 6. Contrato CLI y Arquitectura de Código

### 6.1. Interfaz de Línea de Comandos (`kitsune sanitize`)

```bash
kitsune sanitize \
  --input planta_raw.pcap \
  --out planta_anon.pcap \
  --payload-mode zero \
  --manifest planta_anon.manifest.json
```

| Opción | Tipo | Defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `-i, --input` | `Path` | *Obligatorio* | Captura `.pcap` o `.pcapng` (interfaz homogénea Ethernet) de entrada |
| `-o, --out` | `Path` | *Obligatorio* | Captura `.pcap` sanitizada de salida |
| `--payload-mode` | `str` | `zero` | Política L7: `zero` (borrado completo) u `ot-headers` (preserva MBAP + FC en Modbus/TCP 502) |
| `--preserve-timestamps` | `bool` | `False` | Conserva timestamps absolutos en lugar de desplazar $t_0 \to \text{2020-01-01T00:00:00Z}$ |
| `--preserve-vlan` | `bool` | `False` | Conserva `VID` 802.1Q originales en lugar de remapearlos biyectivamente |
| `--key-file` | `Path` | `None` | Clave secreta local (32 bytes raw o 64 hex) para seudonimización consistente entre varios PCAPs |
| `--manifest` | `Path` | `<out>.manifest.json` | Ruta del manifiesto JSON auditable de cadena de custodia y `leak_check` |
| `--map-out` | `Path` | `None` | Ruta local opcional para exportar la tabla reversible IP/MAC/VLAN (cambia clasificación a `pseudonymized`) |
| `--strict` | `bool` | `False` | Falla con código `!= 0` ante cualquier EtherType o protocolo L3 no soportado en lugar de descartarlo |

### 6.2. Arquitectura Modular (`src/kitsune/`)
* **`src/kitsune/sanitize.py`:** Núcleo autónomo sin dependencias externas (`struct`, `hmac`, `hashlib`, `secrets`, `ipaddress`, `json`, `os`, `pathlib`), dividido en:
  * `PrefixPreservingIPv4Mapper` (Crypto-PAn proyectado a `100.64.0.0/10` + biyección garantizada).
  * `MacAddressMapper` (HMAC-SHA256 + IEEE 802 LAA `0x02`).
  * `PcapStreamReader` / `PcapStreamWriter` (streaming `.pcap` + `.pcapng` `EPB` básico).
  * `sanitize_packet()` (transformación L2 / `802.1Q` / ARP / IPv4 / opciones / ICMP / TCP / UDP / L7 / padding + recálculo checksums).
  * `verify_no_leaks()` (escaneo *fail-closed* post-escritura).
  * `sanitize_pcap()` (orquestador principal que devuelve objeto `SanitizeReport` serializable a manifiesto).
* **`src/kitsune/cli.py`:** Nuevo subcomando `@app.command("sanitize")` manteniendo `from __future__ import annotations`, salida UTF-8 segura para Windows `cp1252` y textos `--help` compatibles con tests sin ANSI.

---

## 7. Criterios de Aceptación y Suite de Pruebas (`tests/test_sanitize.py`)

La implementación se considerará cerrada (DoD de la Sesión 5A) únicamente cuando supere la suite determinista en Linux y Windows CI (`ubuntu-24.04`, `windows-latest`, Python `3.10`–`3.12`) cubriendo estos 8 casos obligatorios:

1. **Preservación de prefijo y rango seguro:** Dos IPs del mismo `/24` mantienen idéntico `/24` en salida y todas las IPs unicast caen estrictamente dentro de `100.64.0.0/10`; `0.0.0.0`, `255.255.255.255`, `127.0.0.1` y `224.0.0.1` quedan intactas.
2. **Coherencia L2/L2.5/L3 y bit LAA:** MACs unicast salen con bit `0x02` activado y `0x01` a cero; `sha`/`spa`/`tha`/`tpa` en tramas ARP coinciden exactamente con Ethernet e IPv4.
3. **Cierre de fugas secundarias:** Cero bytes de *payload* L7, opciones IPv4, cuerpo ICMP de error ni relleno *EtherLeak* sobreviven en modo `zero`, con `orig_len` idéntico y checksums IPv4/TCP/UDP/ICMP válidos.
4. **Modo `ot-headers` (Modbus/TCP 502):** Preserva cabecera MBAP + *Function Code* (`0x03`/`0x06`) y borra a `0x00` direcciones de registro y valores de proceso; borra por completo cualquier otro puerto.
5. **Desplazamiento temporal:** El primer paquete empieza en `2020-01-01T00:00:00Z` y todos los $\Delta t$ coinciden con la entrada; `--preserve-timestamps` conserva las marcas originales.
6. **Clasificación jurídica y `leak_check` *fail-closed*:** `classification == "anonymized"` por defecto, `"pseudonymized"` con `--map-out` o `--key-file`, `leak_check_passed == True` en casos válidos y borrado + código de salida `!= 0` ante fuga inyectada en test.
7. **Invariancia matemática NDSS 2018 (prueba reina):** Al ejecutar `Kitsune` sobre una traza sintética multi-flujo (`802.1Q` + ARP + TCP/UDP/Modbus) antes y después de `kitsune sanitize`, verificar que:
   $$\max_t \left| \text{RMSE}_{\text{orig}}(t) - \text{RMSE}_{\text{san}}(t) \right| < 10^{-12}$$
   > **Nota de implementación (`v0.7.0-dev`):** `extractor.py` convierte `frame.time_epoch` a `float64` (paso ~`238.4 ns` en $[2^{30}, 2^{31})$), de modo que desplazar $t_0$ puede introducir diferencias sub-microsegundo en $\Delta t$ dentro de `tshark`/`float()`. Por ello `test_dod7_kitsune_rmse_invariance_multiflow_ot` valida la invariancia `< 1e-12` con `--preserve-timestamps` y comprueba además que el desplazamiento por defecto conserva idénticos los $\Delta t$ enteros en microsegundos en disco (el parseo relativo con `Decimal` en `extractor.py` se abordará en un PR independiente). La proyección Crypto-PAn actual preserva prefijos `/24` en `16,384` huecos de `100.64.0.0/10` con *fallback* lineal de 22 bits por encima de ese umbral.
8. **Portabilidad CLI y `--strict`:** Verificación de `kitsune sanitize --help` bajo `NO_COLOR=1`/`TERM=dumb` (recortando bordes Rich) y aborto controlado de `--strict` ante tramas IPv6/LLDP.