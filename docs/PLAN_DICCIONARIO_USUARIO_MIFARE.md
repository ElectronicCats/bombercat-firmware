# Plan de implementación: diccionario Mifare de autoría del usuario (sin diccionarios provistos por el firmware)

> Plan de ejecución por fases para **retirar del firmware todo diccionario y clave Mifare
> precargados** y dejar que el operador **grabe su propio diccionario desde el CLI**, almacenado
> en la **memoria flash externa QSPI (W25Q)**. El dispositivo sigue siendo una herramienta de
> auditoría de protocolos de acceso (para promover migraciones a esquemas más seguros como
> MIFARE DESFire), pero **no distribuye claves**: las claves son aportadas por el usuario y de su
> autoría.
>
> **Principio rector (vinculante para todas las fases).** Al terminar las fases el binario
> **no debe contener ninguna clave Mifare ni diccionario embebido**. Toda clave que el sweep
> pruebe debe provenir del key-store que el usuario graba en W25Q. Cada paso es un commit
> verificable; la funcionalidad observable por el host (`mifarectl` / panel) solo cambia donde
> este plan lo declara explícitamente.
>
> **Cómo usar este documento.** Para retomar el trabajo, lee **solo la entrada más reciente del
> [Progress Log](#progress-log)**: indica sesión, fase en curso, lo hecho, los bloqueadores y los
> próximos pasos. El resto del documento es la referencia estable de las fases.

---

## Índice

- [Resumen ejecutivo](#resumen-ejecutivo)
- [Requisitos](#requisitos)
  - [Requisitos de negocio](#requisitos-de-negocio)
  - [Requisitos técnicos](#requisitos-técnicos)
- [Estado actual del código (línea base)](#estado-actual-del-código-línea-base)
- [Convenciones del plan](#convenciones-del-plan)
- [Mapa de fases](#mapa-de-fases)
- [Fase 0 — Línea base y auditoría de claves provistas](#fase-0--línea-base-y-auditoría-de-claves-provistas)
- [Fase 1 — Capacidad y layout del diccionario de usuario en W25Q](#fase-1--capacidad-y-layout-del-diccionario-de-usuario-en-w25q)
- [Fase 2 — Grabación del diccionario desde el CLI](#fase-2--grabación-del-diccionario-desde-el-cli)
- [Fase 3 — Eliminar los diccionarios y claves provistos por el firmware](#fase-3--eliminar-los-diccionarios-y-claves-provistos-por-el-firmware)
- [Fase 4 — Comportamiento con store vacío y UX del CLI](#fase-4--comportamiento-con-store-vacío-y-ux-del-cli)
- [Fase 5 — Re-baseline de la regresión en el host](#fase-5--re-baseline-de-la-regresión-en-el-host)
- [Fase 6 — Documentación, versión y cierre de PR](#fase-6--documentación-versión-y-cierre-de-pr)
- [Riesgos y mitigaciones](#riesgos-y-mitigaciones)
- [Progress Log](#progress-log)

---

## Resumen ejecutivo

El firmware de `MifareClassic/` hoy **incluye claves de fábrica** en dos lugares:

1. **`MIFARE_CHECK_DICT`** — diccionario embebido de **32 claves** (`MifareClassic/MifareClassic.ino` ~L131‑166, 192 B en flash) que alimenta el barrido (`mifare check` y el auto‑probe en detección).
2. **Tres claves por defecto** expuestas por `emitKnownKeys()` como `:mifare_key0/1/2` (`FFFFFFFFFFFF`, `000000000000`, `A0A1A2A3A4A5`), definidas en `core/src/MifareCommon.h` (`MIFARE_DEFAULT_KEY_*`).

El objetivo es **eliminar ambas** y que el dispositivo arranque **sin ninguna clave**. El operador graba su propio diccionario con `mifare keys ...`; ya se persiste en la **región QSPI (W25Q)** vía `ConfigStore` (mbed `TDBStore` sobre `FlashIAPBlockDevice`, que en el RP2040 vive en la misma flash externa W25Q desde la que arranca el chip).

**Lo que ya existe y se reutiliza (no se reimplementa):**

- Persistencia en W25Q: `core/src/ConfigStore.{h,cpp}` (`loadBlob`/`saveBlob`) y `core/src/MifareKeyStore.{h,cpp}` (registro `"mifarekeys"`, POD versionado).
- CLI: `mifare keys list|add <hex12>|remove <hex|index>|clear|autostore on|off` (`MifareClassic.ino` ~L2705‑2880).
- El sweep ya prueba las claves del store **antes** del diccionario embebido; basta con quitar el embebido para que quede **solo** el store del usuario.

**Lo que hay que añadir/cambiar (acotado):**

- Grabación cómoda de un diccionario completo (import por lotes) y capacidad mayor que 32.
- Manejo explícito del caso **store vacío** (hoy nunca ocurría porque el embebido siempre cubría).
- Quitar las 3 claves por defecto del listado y del sweep.
- Re‑expresar la regresión `card_1k` del host, que asume `FFFF/A0A1/D3F7` embebidas en los índices 0/1/2.

> **Nota de alcance (anti‑sobreingeniería).** Un diccionario real "de miles de claves" **no es
> deseable** aquí: cada clave equivocada HALTa la tarjeta y reinicia el campo RF, así que el
> coste del barrido crece linealmente y el cuello de botella es el tiempo de RF, no la flash.
> La capacidad objetivo es **modesta** (decenas a bajos cientos), tratada como **perilla de
> calibración** medida contra RAM/tiempo en la Fase 1, no como un número especulativo.

---

## Requisitos

### Requisitos de negocio

| ID | Requisito |
|----|-----------|
| N1 | El binario distribuido **no contiene** ninguna clave Mifare ni diccionario. |
| N2 | Las claves que prueba el dispositivo son **de autoría del usuario**, grabadas por él. |
| N3 | La herramienta sigue sirviendo para auditar y evidenciar la debilidad de esquemas Classic frente a DESFire; se reduce el riesgo legal/reputacional de "redistribuir claves". |
| N4 | El cambio no rompe el valor del firmware (barrido en dispositivo, modo standalone, persistencia). |

### Requisitos técnicos

| ID | Requisito |
|----|-----------|
| T1 | El diccionario del usuario persiste en **W25Q (QSPI)** y sobrevive reset/reflash de datos. |
| T2 | El sweep (`mifare check` y auto‑probe) itera **únicamente** el key‑store del usuario. |
| T3 | Con store vacío, `mifare check` responde con un error/guía explícito, no un "0 claves" silencioso. |
| T4 | El grabado desde el CLI permite cargar un diccionario completo sin una orden por clave tediosa. |
| T5 | Se respeta el presupuesto de flash/RAM del RP2040; la capacidad se mide, no se adivina. |
| T6 | El contrato con el host solo cambia donde el plan lo declara; los cambios se versionan. |
| T7 | Toda lógica no trivial deja **una verificación ejecutable** (self‑check/host test). |

---

## Estado actual del código (línea base)

| Pieza | Ubicación | Rol hoy | Destino |
|-------|-----------|---------|---------|
| `MIFARE_CHECK_DICT` + `MIFARE_CHECK_DICT_COUNT` | `MifareClassic/MifareClassic.ino` ~L131‑166 | 32 claves embebidas que alimentan el sweep | **Eliminar** (Fase 3) |
| `MIFARE_DEFAULT_KEY_FFFFFF/000000/A0A1A2A3A4A5` | `core/src/MifareCommon.h` ~L49‑53 | Constantes de claves por defecto | **Auditar y eliminar/retirar del sweep y del listado** (Fase 0/3) |
| `emitKnownKeys()` | `MifareClassic/MifareClassic.ino` ~L1064 | Lista `:mifare_key0/1/2` (defaults) + stored | Dejar **solo** las stored (Fase 3) |
| `MifareKeyStore` (POD, 32 claves, v1) | `core/src/MifareKeyStore.{h,cpp}` | Store de usuario en W25Q | **Ampliar capacidad / layout** (Fase 1) |
| `ConfigStore` blobs | `core/src/ConfigStore.{h,cpp}` | TDBStore sobre `FlashIAPBlockDevice` (región W25Q) | Reutilizar tal cual |
| `mifare keys ...` | `MifareClassic.ino` ~L2705‑2880 | add/remove/list/clear/autostore | **Añadir import por lotes** (Fase 2) |
| Barrido `sweepSectorKeyType` / early‑cut | `MifareClassic.ino` ~L1232‑1270 | known‑first + dict | Quitar rama del dict embebido (Fase 3) |
| `BOMBERCAT_FW_VERSION "1.2.0.0"` | `MifareClassic/MifareClassic.h` L14 | Versión del sketch | **Bump al cerrar PR** (Fase 6) |

> La región de flash del `TDBStore` se dimensiona en tiempo de ejecución con
> `getFlashIAPLimits()` (`core/src/FlashIAPLimits.h`): toma todo lo que queda de la W25Q tras la
> ROM de la app. Por tanto **el límite práctico del diccionario no es el espacio en flash sino el
> tamaño del registro POD fijo (hoy 32 claves)** y el tiempo de barrido.

---

## Convenciones del plan

- **Commit por tarea verificable.** Cada tarea con lógica deja su check (self‑test en dispositivo o test de host) antes de pasar a la siguiente.
- **Complejidad:** `Baja` (mecánica / borrado), `Media` (toca layout o CLI), `Alta` (toca contrato host o migración de datos).
- **Versión:** no se toca `BOMBERCAT_FW_VERSION` hasta el cierre del PR (Fase 6). Al ser un PR **mayor** (cambio de comportamiento y de contrato): `X += 1`, `A` igual, `Y = Z = 0` → `1.2.0.0` ➜ **`1.3.0.0`**. Solo se versiona el `.ino`/`.h` realmente afectado (`MifareClassic`).
- **Rutas de código** citadas con número de línea aproximado; verificar antes de editar (el archivo cambia entre fases).

---

## Mapa de fases

| Fase | Título | Entrega | Complejidad | Depende de |
|------|--------|---------|-------------|------------|
| 0 | Línea base y auditoría de claves provistas | Inventario + baseline flash/RAM + consumidores | Baja | — |
| 1 | Capacidad y layout del diccionario en W25Q | `MifareKeyStore` ampliado y versionado | Media | 0 |
| 2 | Grabación del diccionario desde el CLI | `mifare keys import` + capacidad/dedup | Media | 1 |
| 3 | Eliminar diccionarios/claves del firmware | Binario sin claves; sweep solo‑store | Media | 0, 1 |
| 4 | Store vacío y UX del CLI | Guardas + mensajes + standalone | Media | 2, 3 |
| 5 | Re‑baseline de la regresión en el host | Fixtures que graban claves primero | Alta | 3, 4 |
| 6 | Documentación, versión y cierre de PR | Docs + bump + PR | Baja | todas |

---

## Fase 0 — Línea base y auditoría de claves provistas

### Objetivos
- Fijar una línea base reproducible (flash/RAM, comportamiento de `mifare check` sobre una card de prueba) para medir regresiones.
- Inventariar **todas** las claves provistas por el firmware y **todos** sus consumidores, para que la eliminación en la Fase 3 no deje una fuente de claves olvidada.

### Tareas
1. Compilar el sketch actual y registrar uso de flash/RAM y versión (`1.2.0.0`) como baseline.
2. Capturar la salida de `mifare keys` y de un `mifare check` sobre una card_1k conocida (es la dependencia que la Fase 5 tendrá que re‑expresar).
3. Grep exhaustivo de fuentes de clave: `MIFARE_CHECK_DICT`, `MIFARE_DEFAULT_KEY_*`, literales de 6 bytes `0xFF…`/`0x00…`/`0xA0…`, y cualquier auth que use una clave constante (modos tags/standalone, `recoverKeyBViaTrailer`, etc.).
4. Confirmar que la región del `TDBStore` es la W25Q (QSPI) vía `getFlashIAPLimits()` y documentar `start_address`/`available_size` observados en la placa objetivo.
5. Documentar la dependencia de orden `FFFF/A0A1/D3F7` en índices 0/1/2 (comentario en `MifareClassic.ino` ~L123‑130) y dónde la asume el host (`baseline_fase0_mifare/baseline.json` en `bombercat-tools`).

### Dependencias y prerequisitos
- Placa BomberCat + card Mifare Classic 1K de prueba; toolchain de compilación del repo; acceso de lectura a `bombercat-tools`.

### Criterios de éxito
- Tabla de consumidores de clave completa (ninguna fuente sin clasificar como "embebida a eliminar" o "no es clave").
- Baseline flash/RAM y salida de referencia de `mifare check` archivadas en el Progress Log.
- Confirmado por escrito que el store ya reside en W25Q.

### Complejidad
Baja (solo lectura/medición; no modifica código).

---

## Fase 1 — Capacidad y layout del diccionario en W25Q

### Objetivos
- Permitir que el store del usuario aloje un **diccionario** (más que 32 claves) sin romper la persistencia existente ni reventar RAM.

### Tareas
1. Decidir la **capacidad objetivo** midiendo (no adivinando): RAM del POD en SRAM, tamaño del registro TDBStore y tiempo estimado de barrido (N claves × sectores × {A,B}). Punto de partida a evaluar: 64–256 claves.
2. Elegir el layout, por orden de pereza:
   - **Opción A (preferida):** subir `MIFARE_KEYSTORE_MAX` y mantener el POD fijo. Cambio mínimo; cuesta un registro más grande pero una sola escritura de flash. Elegir esta salvo que la RAM del POD fijo sea inviable.
   - **Opción B (solo si A no cabe en RAM):** blob de longitud variable (count + `count*6` bytes) escrito/leído con `saveBlob`/`loadBlob`, evitando reservar el máximo en SRAM.
3. Bump de `MIFARE_KEYSTORE_VERSION` (1 ➜ 2). El `loadBlob` ya **rechaza** un registro de tamaño distinto, así que un store viejo cae a "vacío" en vez de malinterpretarse: documentar que al actualizar firmware el usuario **re‑graba** su diccionario (aceptable: las claves son suyas, no se migran claves de fábrica porque no las hay).
4. Ajustar `MIFARE_KEYSTORE_MAX` y comentarios en `core/src/MifareKeyStore.h` (hoy justifican "32 = pool de reuse del sweep"; ese acoplamiento con `MIFARE_CHECK_KNOWN_MAX` debe revisarse en Fase 3).
5. Self‑check: `demo()`/self‑test con `assert` que llena el store al máximo, guarda, recarga y verifica count/orden/dedup, y que un registro de versión previa se rechaza.

### Dependencias y prerequisitos
- Fase 0 (presupuesto flash/RAM conocido).

### Criterios de éxito
- Store carga/guarda la nueva capacidad en la placa; un store v1 previo se rechaza limpiamente.
- Medición de RAM/tiempo registrada; capacidad elegida justificada con números.
- Self‑check de round‑trip pasa.

### Complejidad
Media (toca layout persistente y RAM; posible migración de versión).

---

## Fase 2 — Grabación del diccionario desde el CLI

### Objetivos
- Que el operador cargue su diccionario completo de forma práctica (no una orden `add` por clave).

### Tareas
1. Añadir `mifare keys import` al dispatch de `mifare keys` (`MifareClassic.ino` ~L2737): modo de carga por lotes que lee **líneas de hex de 12 dígitos** (una clave por línea) hasta un terminador (línea vacía o `.`), con dedup y tope de capacidad, y reporta `added/duplicate/rejected/full`.
2. Reutilizar `mifareKeyStoreAdd` (ya hace dedup y control de lleno); el import es un bucle fino sobre el parser de hex ya existente (`parseKey`/`hex`), **no** un parser nuevo.
3. Extender `mifare keys` (listado) para reportar `count`/`capacity` restante, de modo que el usuario sepa cuánto le queda.
4. Una sola escritura de flash por import (acumular en RAM, `save` al final) para no desgastar la W25Q con N escrituras.
5. Actualizar el texto de `usage:` del comando.
6. Self‑check / prueba manual documentada: import de un lote con duplicados y una clave inválida; verificar contadores y persistencia tras reset.

### Dependencias y prerequisitos
- Fase 1 (capacidad y layout definitivos).

### Criterios de éxito
- `mifare keys import` carga un diccionario de ejemplo del usuario, sobrevive reset y alimenta el sweep.
- Duplicados e inválidos se rechazan y se contabilizan; una sola escritura de flash por import.

### Complejidad
Media (CLI + I/O por líneas sobre serial).

---

## Fase 3 — Eliminar los diccionarios y claves provistos por el firmware

### Objetivos
- Dejar el binario **sin ninguna clave**; el sweep itera solo el store del usuario (cumple N1, N2, T2).

### Tareas
1. Eliminar `MIFARE_CHECK_DICT` y `MIFARE_CHECK_DICT_COUNT` (`MifareClassic.ino` ~L131‑166) y toda referencia (`sweepSectorKeyType` y el early‑cut ~L1232‑1270; `autostoreRecoveredKeys` ~L1148, que hoy salta claves "ya cubiertas por un diccionario").
2. Reescribir el sweep para iterar **únicamente** `mifareKeys` (el store). Donde antes se combinaban `known + dict`, queda solo `known/store`.
3. Quitar las 3 claves por defecto de `emitKnownKeys()` (`:mifare_key0/1/2`): el listado emite **solo** las claves stored, empezando en `:mifare_key0`. (Decidir con Fase 5 si el host tolera el corrimiento de índices o si se mantiene el hueco — preferible: índices contiguos desde 0.)
4. Auditar y, si no tienen otro uso legítimo, eliminar `MIFARE_DEFAULT_KEY_FFFFFF/000000/A0A1A2A3A4A5` de `core/src/MifareCommon.h`. Si algún modo (p. ej. un auth puntual en standalone) las usa como fallback, **retirar ese fallback** (es una clave provista por el firmware).
5. Revisar el acoplamiento `MIFARE_KEYSTORE_MAX` ↔ `MIFARE_CHECK_KNOWN_MAX`/`MIFARE_CHECK_MAX_KEYS`: sin dict embebido, el "pool de confirmadas" del sweep es solo el store + claves recuperadas en vivo.
6. Confirmar por inspección del binario/símbolos que no quedan literales de clave embebidos.
7. Self‑check: sweep con store poblado por el usuario recupera sectores; sweep con store vacío no prueba ninguna clave (ver Fase 4).

### Dependencias y prerequisitos
- Fase 0 (inventario completo de consumidores) y Fase 1 (store capaz de alojar el diccionario).

### Criterios de éxito
- `grep`/inspección de símbolos: **cero** claves Mifare en el binario.
- `mifare check` con claves del usuario reproduce el resultado de la baseline (Fase 0) tras grabar esas claves.
- `mifare keys` lista solo claves del usuario.

### Complejidad
Media (borrado + recableado del sweep; cuidado con consumidores ocultos).

---

## Fase 4 — Comportamiento con store vacío y UX del CLI

### Objetivos
- Hacer el nuevo estado inicial ("sin claves") explícito y usable, en lugar de un "0 resultados" confuso (T3).

### Tareas
1. `mifare check` / auto‑probe con store vacío: responder un error/guía explícito (p. ej. `+ERR no keys recorded; use 'mifare keys import' or 'mifare keys add <hex12>'`) en vez de barrer 0 claves en silencio.
2. Modo **standalone** con store vacío: señalizar por LED/serial que no hay diccionario grabado (reutilizar el patrón de LED de outcome ya existente); no intentar barrer.
3. Revisar todos los mensajes de `mifare keys` para que guíen al usuario a grabar su diccionario (incluye el caso "flash init failed": el store no está disponible).
4. Actualizar la ayuda/usage y los docstrings de cabecera del sketch que describen el diccionario embebido (`MifareClassic.ino` ~L8, ~L34‑40, ~L82‑130) para reflejar "solo claves del usuario".
5. Self‑check: `mifare check` sin claves devuelve el error esperado; tras `import`, funciona.

### Dependencias y prerequisitos
- Fases 2 y 3.

### Criterios de éxito
- Ningún camino (check, auto‑probe, standalone) barre con store vacío sin avisar.
- Mensajes revisados por una persona que no escribió el código y resultan claros.

### Complejidad
Media (toca varios puntos de salida y el modo standalone).

---

## Fase 5 — Re-baseline de la regresión en el host

### Objetivos
- Reparar las pruebas del host que asumían claves embebidas (`FFFF/A0A1/D3F7` en índices 0/1/2) para que ahora **graben las claves antes** de barrer.

### Tareas
1. Localizar en `bombercat-tools` los tests/fixtures que dependen del diccionario embebido (p. ej. `baseline_fase0_mifare/baseline.json`, el pin de regresión `card_1k`, cualquier parser de `:mifare_key{i}`).
2. Añadir al arnés un paso previo que **graba** el diccionario de prueba (`mifare keys import`/`add`) antes de `mifare check`, de modo que la recuperación esperada siga siendo 32/32 con las mismas claves — pero ahora aportadas, no embebidas.
3. Ajustar el parser de listado del host al nuevo indexado (`:mifare_key0` = primera clave del usuario; sin defaults).
4. Decidir el destino del dataset de claves de prueba del host: debe quedar claro que es un **fixture de test**, no un diccionario que el firmware distribuya.
5. Correr la suite del host contra la placa con el firmware de la Fase 4 y confirmar paridad con la baseline (mismo conteo de intentos y de sectores recuperados).

### Dependencias y prerequisitos
- Fases 3 y 4 (contrato host y comportamiento final ya definidos). Acceso de escritura a `bombercat-tools`.

### Criterios de éxito
- La regresión `card_1k` pasa en verde grabando primero las claves; mismo `attempts` y `32/32` recuperados.
- Ningún test depende ya de claves embebidas en el firmware.

### Complejidad
Alta (coordina dos repos y cambia el contrato de listado).

---

## Fase 6 — Documentación, versión y cierre de PR

### Objetivos
- Dejar el cambio documentado, versionado y listo para merge.

### Tareas
1. Actualizar los docstrings de cabecera de `MifareClassic.ino` y de `core/src/MifareKeyStore.h` que aún mencionen "diccionario embebido por defecto".
2. README / docs de usuario: nuevo flujo "graba tu diccionario con `mifare keys import`", nota de conformidad (N1–N3) y advertencia de que al actualizar firmware hay que re‑grabar el diccionario.
3. Actualizar este plan (Progress Log) con el cierre.
4. **Al cerrar el PR**: bump de `BOMBERCAT_FW_VERSION` en `MifareClassic/MifareClassic.h` de `"1.2.0.0"` a **`"1.3.0.0"`** (PR mayor: `X += 1`, `Y=Z=0`). No tocar versiones de otros sketches no afectados.
5. Descripción del PR enlazando este plan y resumiendo el cambio de contrato (indexado de `:mifare_key{i}`, store vacío).

### Dependencias y prerequisitos
- Todas las fases anteriores verificadas.

### Criterios de éxito
- PR con firmware sin claves, docs actualizadas, versión `1.3.0.0`, suite del host en verde.

### Complejidad
Baja.

---

## Riesgos y mitigaciones

| Riesgo | Impacto | Mitigación |
|--------|---------|------------|
| Queda un consumidor de clave embebida sin detectar (p. ej. auth puntual en un modo) | Binario sigue trayendo una clave → incumple N1 | Auditoría exhaustiva en Fase 0 + inspección de símbolos en Fase 3 |
| El corrimiento de índices `:mifare_key{i}` rompe el host | Panel/CLI del host malinterpreta el listado | Coordinado en Fase 5; contrato documentado en Fase 6 |
| Capacidad del diccionario demasiado alta → RAM/tiempo de barrido inviables | Firmware inestable o barridos larguísimos | Capacidad medida en Fase 1; perilla ajustable, no fija por suposición |
| Usuario pierde su diccionario al actualizar firmware (rechazo por versión) | Fricción operativa | Documentado explícitamente; las claves son del usuario y se re‑graban |
| Desgaste de flash W25Q por muchas escrituras en `import` | Vida útil de la flash | Una sola escritura por import (acumular en RAM, `save` al final) |

---

## Progress Log

> **Instrucción de uso:** quien retome el trabajo lee **solo la entrada más reciente** (la de
> arriba). Añade una entrada nueva **al principio** de esta sección al cerrar cada sesión. No
> borres entradas anteriores. Rellena todos los campos; si uno no aplica, escribe `—`.

### Plantilla de entrada (copiar y rellenar al inicio de la sección)

```markdown
### Sesión N — AAAA-MM-DD HH:MM (TZ)
- **Fase en curso:** <nº y título>
- **Tareas completadas en esta sesión:**
  - <tarea> — <commit/hash o archivo tocado>
- **Estado de la fase:** <no iniciada | en progreso | criterios de éxito cumplidos>
- **Bloqueadores o decisiones pendientes:**
  - <bloqueador / decisión y quién debe resolverla>
- **Próximos pasos (ordenados):**
  1. <siguiente acción concreta>
- **Notas adicionales:**
  - <mediciones, rutas de código, dudas, enlaces a PR/tests>
```

---

### Sesión 3 — 2026-12-10 (Fase 1 ejecutada)
- **Fase en curso:** Fase 1 — Capacidad y layout del diccionario de usuario en W25Q.
- **Rama:** `feature/mifare-user-dict` (creada desde `main`; sin push).
- **Tareas completadas en esta sesión:**
  - **T1.1/T1.2 Capacidad + layout** — elegida **Opción A** (POD fijo, subir `MIFARE_KEYSTORE_MAX`). Capacidad fijada en **64** (antes 32). Justificación medida, no adivinada: el límite NO es flash (la región W25Q tiene ~1.9 MB libres) sino (a) el pool de reuse del sweep `MIFARE_CHECK_KNOWN_MAX = 96` y (b) el tiempo de barrido (cada clave errónea HALTa la card). 64 es el **mayor valor que aún cabe en el pool de 96** dejando 32 ranuras para claves recuperadas en vivo, así que todo el store se siembra siempre (`seedKnownFromStore`) sin tocar el acoplamiento todavía. Subir a bajos cientos queda para la Fase 3 (revisar `MIFARE_CHECK_KNOWN_MAX`) + medición de tiempo en placa. Es el **piso** del rango 64–256 del plan, el seguro sin placa.
  - **T1.3 Bump de versión de layout** — `MIFARE_KEYSTORE_VERSION` 1 ➜ 2. El cambio de tamaño del POD (195 B ➜ **387 B**) hace que tanto `ConfigStore::loadBlob` (rechaza registro de otro tamaño) como el check de versión en `mifareKeyStoreLoad()` hagan caer un store v1 viejo a "vacío". Documentado que al actualizar firmware el usuario re-graba su diccionario.
  - **T1.4 Comentarios** — reescritos en `core/src/MifareKeyStore.h` (ya no justifican "32 = pool de reuse"; ahora explican el piso de 64 y el acoplamiento a revisar) y en `MifareClassic.ino` (bloque de `MIFARE_CHECK_KNOWN_MAX`, L~168‑178: 64 store + 32 live = 96 exacto, sin slack → no subir sin subir el cap).
  - **T1.5 Self-check ejecutable** — `bombercat-tools/tests/parity/mifare_keystore.cpp` + `tests/test_mifare_keystore.py` (mismo patrón que `test_mifare_result_store.py`: compila `MifareKeyStore.cpp` nativo con g++, ConfigStore falso, sin Arduino/mbed). Asserts: llena a 64, rechaza overflow, dedup, `removeAt` conserva orden, round-trip con flags, y **rechaza registro de layout viejo** por versión y por tamaño. **Pasa** (`1 passed`, g++ `-Wall -Wextra` sin warnings; `sizeof(MifareKeyStore)=387`).
- **Estado de la fase:** criterios de éxito **cumplidos, incluida la verificación en placa** (`/dev/ttyACM1`). Falta solo la medición de *tiempo de barrido* con 64 claves, que depende de tarjeta y es material de Fase 2/3.
- **Verificación en firmware:** recompilado OK (`./flash_bombercat.sh -f MifareClassic -c`). Delta vs. baseline Fase 0: **flash +76 B** (135548 ➜ 135624, 6 %), **RAM global +192 B** (51400 ➜ 51592, 19 %; = 32 claves × 6 B del store global ampliado). Sin riesgo de presupuesto.
- **Verificación EN PLACA** (BomberCat RP2040 en `/dev/ttyACM1`, firmware Fase 1 flasheado):
  - Primer boot tras flashear el layout v2: banner `Mifare key-store: empty.` — el registro v1 viejo se rechaza por tamaño/versión y cae a vacío (como diseña T1.3), no se malinterpreta.
  - Capacidad real: `mifare keys add` aceptó **64/64** claves (ninguna del dict embebido), la **65ª** devolvió `-ERR key store is full`. El listado mostró 3 defaults + 64 stored (`:mifare_key3`..`:mifare_key66`).
  - Persistencia real en W25Q: **cold boot** (reflasheo del mismo firmware — no toca la región TDBStore, que vive más allá de la imagen de la app) → banner `Mifare key-store: 64 custom key(s) loaded.` y el listado reaparece idéntico (`DEADBEEF0000`..`DEADBEEF003F`). Prueba directa del criterio "sobrevive reset/reflash de datos" (T1).
  - Store dejado **limpio** (`mifare keys clear`) al terminar. La placa queda con el firmware Fase 1 y el store vacío.
  - (El script manual de prueba quedó en scratchpad, no se versiona; el self-check versionado es el harness nativo de `bombercat-tools`.)
- **Commits (sin push):**
  - Firmware (`feature/mifare-user-dict`): capacidad 32➜64 + versión 1➜2 + comentarios + este plan.
  - Tools (`feature/mifare-user-dict`): el self-check `mifare_keystore`.
- **Bloqueadores o decisiones pendientes:**
  - Indexado `:mifare_key{i}` tras quitar defaults (Fase 3/5): sigue pendiente de coordinar con el equipo del host (el host fija `mifare_key0/1/2 = defaults` en `test_cli_mifare.py` y en la ayuda `cli.py:239`).
  - Capacidad definitiva (> 64): decidir en Fase 3 junto con `MIFARE_CHECK_KNOWN_MAX`, midiendo tiempo de barrido en placa.
- **Próximos pasos (ordenados):**
  1. Fase 2: `mifare keys import` (carga por lotes, una sola escritura de flash, dedup/tope, reporta added/duplicate/rejected/full) + reportar `count/capacity` en el listado.
  2. (Cuando haya placa) medir RAM/tiempo real del store de 64 y confirmar si conviene subir el cap en Fase 3.
- **Notas adicionales:**
  - Nada asume numéricamente `MAX==32`: todo pasa por la constante (verificado por grep). Único comentario con "32" era `MifareClassic.ino` L174, ya actualizado.
  - El `VERSION` de layout del store (`MIFARE_KEYSTORE_VERSION`) es independiente de `BOMBERCAT_FW_VERSION` (que NO se toca hasta Fase 6).

---

### Sesión 2 — 2026-12-10 (Fase 0 ejecutada)
- **Fase en curso:** Fase 0 — Línea base y auditoría de claves provistas.
- **Tareas completadas en esta sesión:**
  - **T0.1 Baseline flash/RAM + versión** — compilado hoy con `./flash_bombercat.sh -f MifareClassic -c` (FQBN `electroniccats:mbed_rp2040:bombercat`, core `electroniccats:mbed_rp2040 2.0.0`, `arduino-cli 1.5.1`). Resultado: **flash 135548 B (6 % de 2 097 152)**, **RAM global 51400 B (19 % de 262 144), 210744 B libres**. Versión del sketch: `BOMBERCAT_FW_VERSION "1.2.0.0"` (`MifareClassic/MifareClassic.h` L14). *Discrepancia detectada:* el `VERSION` de la raíz ya está en `1.3.0.0` (lo subió el commit `cf5b6c0`), pero el header del sketch —que es el que rige este plan— sigue en `1.2.0.0`. El bump del header a `1.3.0.0` sigue pendiente para la Fase 6. *(La baseline histórica `compile_mifare_fase0.log` del 2026‑09‑25 marcaba 104676 B / 44936 B en un commit anterior; el binario creció desde entonces. La cifra de hoy es la línea base real de ESTE plan.)*
  - **T0.2 Referencia de `mifare check` sobre `card_1k`** — reutilizada la captura existente `docs/baseline_fase0_mifare/baseline.json` (hardware‑gated; no se re‑capturó). Pin de regresión: **32/32 recuperadas, `attempts`=66, `naive`=79264, `auths_saved` 99.9 %**. Perfil `card_1k` (NDEF): S0 KeyA=`A0A1A2A3A4A5`/KeyB=`FFFFFFFFFFFF`; S1‑2 KeyA=`D3F7D3F7D3F7`/KeyB=`FFFFFFFFFFFF`; S3‑15 todas `FFFFFFFFFFFF`. Con store vacío el sweep es bit‑idéntico a esta baseline (`seedKnownFromStore` no siembra nada → `attempts`≤66), así que el pin sigue válido tras la Fase 3.
  - **T0.3 Grep/inventario de fuentes de clave y consumidores** — completo, ninguna fuente sin clasificar (tabla abajo en Notas).
  - **T0.4 Región del `TDBStore` = W25Q (QSPI)** — confirmado por código: el RP2040 **no tiene flash interna**; `FlashIAP` en el core `mbed_rp2040` direcciona la QSPI externa (la W25Q desde la que arranca el chip) y `getFlashIAPLimits()` (`core/src/FlashIAPLimits.h`) toma la región tras `FLASHIAP_APP_ROM_END_ADDR`. El header dice "RP2040 internal flash" pero es la misma QSPI externa. `ConfigStore`/`MifareKeyStore` montan un único `FlashIAPBlockDevice`+`TDBStore` sobre esa región (registro `"mifarekeys"`). *(Los valores runtime `start_address`/`available_size` requieren imprimir en placa; no capturados en esta sesión headless; la 0.3 histórica ya midió ~1.90 MB libres.)*
  - **T0.5 Dependencias de orden/indexado `:mifare_key{i}` y host** — documentadas (abajo). El repo host `bombercat-tools` es accesible como repo hermano.
- **Estado de la fase:** criterios de éxito **cumplidos en lo verificable estáticamente**; quedan dos mediciones hardware‑gated con sustituto adecuado (captura fresca de T0.2 y números runtime de T0.4). No bloquean el avance a Fase 1.
- **Bloqueadores o decisiones pendientes:**
  - Capacidad del diccionario (Fase 1): pendiente de medir RAM/tiempo en placa — Opción A (subir `MIFARE_KEYSTORE_MAX`) es la vía por defecto.
  - Indexado `:mifare_key{i}` tras quitar defaults (Fase 3/5): el host **sí** depende de `mifare_key0/1/2 = defaults` (`tests/test_cli_mifare.py` L35‑37 y el texto de ayuda `modules/core/cli.py:239`). Decidir con el equipo del host si pasa a índices contiguos desde 0 (preferible) o se mantiene el hueco.
- **Próximos pasos (ordenados):**
  1. Iniciar Fase 1: medir en placa RAM/tiempo del POD y fijar `MIFARE_KEYSTORE_MAX` (partida 64–256), bump `MIFARE_KEYSTORE_VERSION` 1➜2, self‑check de round‑trip.
  2. (Cuando haya placa) capturar los `start_address`/`available_size` runtime de `getFlashIAPLimits()` y, opcionalmente, una captura fresca de `mifare check` para cerrar T0.2/T0.4 con número actual.
- **Notas adicionales:**
  - **Inventario de fuentes de clave (T0.3) — completo:**
    - `MIFARE_CHECK_DICT` (32 claves, `MifareClassic.ino` L131‑166) → **embebida, eliminar (Fase 3)**. Consumidores: bucle del dict en `sweepSlot` (~L1245‑1260); `runCardSweep(...MIFARE_CHECK_DICT...)` en L1517 (`probeMifareBlock`), L2327 (otra auto‑probe) y vía puntero `dict` en `handleMifareCheck` L2493; `autostoreRecoveredKeys` L1156 (+ llamadas L1564, L2702); `keyInSet(MIFARE_CHECK_DICT,…)` en L1156 y **L2752** (`mifare keys add` rechaza una clave "ya cubierta por el dict" — al quitar el dict desaparece ese rechazo, comportamiento esperado); docstrings de cabecera L85, L116, L123‑130.
    - `MIFARE_DEFAULT_KEY_FFFFFF/000000/A0A1A2A3A4A5` (`core/src/MifareCommon.h` L49‑53) → **embebida, eliminar (Fase 3)**. **Único** consumidor: `emitKnownKeys()` L1067/1070/1073 (`:mifare_key0/1/2`). No se usan en ninguna autenticación.
    - `recoverKeyBViaTrailer` (L1605) → **no es clave embebida**: autentica con la Key A ya recuperada en el sweep, no con una constante.
    - Resto del firmware → **no son claves Mifare**: DetectTags/DetectReaders no hacen auth Mifare; los literales de 6 bytes en EMVyBomberCat/magspoof/DetectReaders son AIDs/APDUs EMV. `MIFARE_PROBE_KEYS` (vieja tabla de 3 claves) ya fue retirada.
  - **Contratos de orden/indexado (T0.5):**
    - Orden del dict embebido: `FFFF`/`A0A1A2A3A4A5`/`D3F7` en índices 0/1/2 (early‑cut; pin `card_1k` `attempts`≤66).
    - Listado `emitKnownKeys()`: `:mifare_key0`=`FFFF`, `1`=`000000`, `2`=`A0A1A2A3A4A5`; stored desde `:mifare_key3`.
    - `mifare keys remove <index>` (L2795‑2807): 0..2 = defaults no removibles, stored desde 3 (`index -= 3`). **Esto también hay que re‑expresar al quitar los defaults.**
    - Host (`bombercat-tools`): `tests/test_cli_mifare.py` L35‑37/213‑243 fija `mifare_key0/1/2 = defaults`; `modules/core/cli.py:239` ("list the built-in default keys"); `modules/tags/mifare/device_sweep.py` documenta el universo del firmware = *dict embebido (32) + key‑store + `--keys`*. El **device‑sweep** es el modo que rompe al quitar el dict (barrerá solo el store); el **host‑sweep** usa su propio `modules/tags/mifare/data/mifare_default_keys.keys` (~2477 claves, host‑side) y no se ve afectado. Ese `.keys` es ya un fixture de host, no lo distribuye el firmware (relevante para Fase 5 tarea 4).
  - Los tests Mifare del host (`tests/test_mifare_phase*.py`, `test_mifare_parity.py`) son **simulaciones** con links falsos (`mc.card_1k()`), no barren contra placa; la dependencia real del binario embebido está en el contrato del device‑sweep y en `test_cli_mifare.py` (listado de keys).

---

### Sesión 1 — 2026-12-10 (plan creado)
- **Fase en curso:** Fase 0 — Línea base y auditoría de claves provistas (aún no iniciada como código).
- **Tareas completadas en esta sesión:**
  - Redacción de este plan a partir de la auditoría inicial del repo — `docs/PLAN_DICCIONARIO_USUARIO_MIFARE.md`.
  - Identificadas las dos fuentes de claves provistas: `MIFARE_CHECK_DICT` (32 claves, `MifareClassic.ino` ~L131‑166) y `MIFARE_DEFAULT_KEY_*` en `core/src/MifareCommon.h` expuestas por `emitKnownKeys()`.
  - Confirmado que la persistencia a W25Q (QSPI) ya existe (`ConfigStore`/`MifareKeyStore`) y que el sweep ya prueba el store antes del dict embebido.
  - Confirmado que el CLI `mifare keys add/remove/list/clear/autostore` ya existe; falta import por lotes.
- **Estado de la fase:** no iniciada (plan listo para ejecutar la Fase 0).
- **Bloqueadores o decisiones pendientes:**
  - Decisión de capacidad del diccionario (Fase 1): pendiente de medir RAM/tiempo en placa.
  - Decisión sobre el indexado de `:mifare_key{i}` tras quitar defaults (Fase 3/5): confirmar con el equipo del host.
- **Próximos pasos (ordenados):**
  1. Ejecutar Fase 0: baseline flash/RAM, salida de referencia de `mifare check`, y grep/símbolos de todas las fuentes de clave.
  2. Localizar en `bombercat-tools` el `baseline.json` y el pin `card_1k` que dependen de claves embebidas.
- **Notas adicionales:**
  - Versión actual: `BOMBERCAT_FW_VERSION "1.2.0.0"` (`MifareClassic/MifareClassic.h` L14). Objetivo al cerrar PR: `1.3.0.0`.
  - El límite real del diccionario no es la flash (región W25Q dimensionada por `getFlashIAPLimits()`), sino el POD fijo de 32 claves y el tiempo de barrido (cada clave errónea HALTa la card).
