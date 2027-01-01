# Comprobar el paquete antes de que arranque el servidor

> 🌐 [English](protect.md) · [Русский](protect.ru.md) · **Español** · [Français](protect.fr.md) · [中文](protect.zh.md)

*Desde la 0.45.0.*

`"command": "npx", "args": ["-y", "some-mcp"]` significa: ejecuta lo último que se haya publicado con ese nombre. Si alguien tomó el control del paquete hace una hora, su código corre antes de que exista una descripción de herramienta que leer, y revisar las descripciones llega tarde. Una versión así conserva el nombre del paquete, su editor y a menudo la lista de herramientas. Lo que no tiene es antigüedad: de 46 paquetes npm con `mcp` en el nombre que parecen secuestrados, OpenSSF había listado 35 en los tres días siguientes a la versión maliciosa ([datos](https://github.com/alexar76/warden/tree/main/docs/evidence/before-start-2026-12-26)).

Por eso, antes de que arranque un servidor, WARDEN mira qué versión recibiría su línea:

| Qué encuentra WARDEN | `scan`, `wrap` | Código |
|---|---|---|
| Publicada hace menos de tres días | no se inicia; `wrap` inicia la versión más nueva con antigüedad suficiente | `RELEASE_TOO_NEW`, `RELEASE_HELD_BACK` |
| Está en la lista de paquetes maliciosos de hoy | no se inicia; si la línea no nombra una versión, `wrap` inicia la más nueva con antigüedad suficiente que no esté en la lista | `KNOWN_MALICIOUS_PACKAGE`, `RELEASE_HELD_BACK` |
| La caché de un lanzador en esta máquina guarda una versión de esa lista | no se inicia: se descargó aquí y lo más probable es que se ejecutara | `MALICIOUS_COPY_CACHED` |
| La versión exacta fue retirada | no se inicia | `RELEASE_REMOVED` |
| PyPI ha puesto el proyecto en cuarentena, o npm ha dejado un paquete vacío en su lugar | no se inicia | `RELEASE_QUARANTINED` |
| WARDEN no puede saber qué código arrancaría: una opción que no conoce, una línea de shell con varios lanzadores, un repositorio git sin commit | se informa, con el motivo | `RELEASE_NOT_CHECKED` |
| Nadie ha registrado el nombre | se informa: quien lo registre decide qué ejecutas | `PACKAGE_NOT_FOUND` |
| El registro no respondió | se informa; `wrap` inicia la versión del último arranque | `RELEASE_AGE_UNKNOWN`, `RELEASE_REMEMBERED` |

Cubre `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run` y `pipx run`, también con varios paquetes en una línea. Mira también a través de `env …`, `cmd /c …` y `sh -c "…"`, y sigue los ajustes `npm_config_…` y `UV_…` de la entrada. Un servidor que arranca desde una ruta o desde Docker no tiene una versión que consultar.

El camino de una línea, desde su texto hasta el servidor en marcha:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  L["línea de arranque<br/>npx -y some-mcp"] --> Q["WARDEN mira qué versión recibiría<br/>npm o PyPI · la lista de hoy<br/>y las cachés de los lanzadores en esta máquina"]
  Q -- "más de 3 días,<br/>en ninguna lista" --> S["el servidor arranca"]
  Q -- "menos de 3 días o<br/>en la lista de maliciosos" --> O["wrap busca la versión más nueva con<br/>antigüedad suficiente y fuera de la lista"]
  Q -- "retirada, en cuarentena o<br/>copia maliciosa en la caché" --> X["no se inicia"]
  O -- "la hay" --> S
  O -- "no la hay, o la línea<br/>nombra una versión exacta" --> X
  S --> T["ahora se leen sus herramientas:<br/>reglas, fijaciones, archivo lock"]
```

`scan` no busca otra versión: para él, demasiado nueva significa no iniciarla. Dice cuál usar en su lugar.

## Un solo comando: `protect`

```bash
npx -y @aimarket/warden@0.46.1 protect
```

Lee las configuraciones de Claude Code, Claude Desktop, Cursor, VS Code y Windsurf y muestra lo que escribiría. Nada cambia hasta que añades `--apply`. Esto escribió para el servidor de referencia el 26 de diciembre de 2026, cuando la versión 2.5.1 tenía 19 horas:

```text
  changed  everything
           - @modelcontextprotocol/server-everything@latest
           + --before=2026-12-23T19:02:58Z
           + @modelcontextprotocol/server-everything@2.5.0
           @modelcontextprotocol/server-everything 2.5.1 is 19 hours old, under the limit of 3 days until 2026-12-28; 2.5.0 is 8 days old.
           Its dependencies stay as they were on 2026-12-23.
```

- **La versión exacta**: una posterior no se ejecuta hasta que tú lo digas.
- **La fecha** sujeta los paquetes que hay debajo. Una versión exacta no lo hace: sus dependencias se resuelven de nuevo en cada máquina nueva y tras cada limpieza de caché. `npx --before` y `uvx --exclude-newer` ignoran todo lo publicado después, en todo el árbol. Instaladas dos veces con la caché vacía, las líneas escritas dieron los mismos paquetes con los mismos hashes. Los demás lanzadores no tienen esa opción para una sola ejecución, así que solo reciben la versión. Tampoco se escribe la fecha donde npm ya espera por su cuenta (`min-release-age` en `.npmrc`): npm 11.11 a 11.15 no admite las dos cosas a la vez.
- **Solo cambia la línea de arranque.** Los comentarios, el orden y el formato del archivo se quedan. `protect --undo` devuelve las líneas del último `--apply`, salvo que las hayas editado después; si lo llamas otra vez, las del anterior. `CONFIG…`, `--project` y `--client` lo limitan a esos archivos. Un archivo de solo lectura o que no es UTF-8 se deja como está y se nombra.

Reinicia el cliente al terminar. Más adelante, `protect --update` mueve versiones y fechas hasta la versión más nueva con antigüedad suficiente.

`protect --wrap --apply` escribe en su lugar `warden-mcp wrap` delante de cada servidor. Entonces la comprobación se repite en cada arranque, se toma sola la versión más nueva con antigüedad suficiente y se fijan también las definiciones de las herramientas. Con la primera forma no hay nada entre el cliente y el servidor; esta se mantiene al día sola. Las opciones que des entran en la línea, y una línea con un WARDEN anterior pasa a esta versión.

| Opción | Qué hace |
|---|---|
| `--project`, `--client NAME`, `CONFIG…` | solo esos archivos |
| `--min-release-age 7`, `12h` | cuánto esperar: días u horas |
| `--min-release-age-exclude NAME` | toma la versión más nueva de este paquete con cualquier antigüedad; `@scope/*` para un ámbito |
| `--no-dependency-cutoff` | no escribe fecha |
| `--json` | el plan en JSON |

Código de salida `0`: hecho, o nada que hacer. `1`: un servidor no debería iniciarse, o una línea necesita a una persona, también cuando el registro no respondió. `2`: un archivo no se pudo leer o escribir, u otro error.

`scan` y `wrap` aceptan las mismas opciones `--min-release-age`; allí `0` desactiva la espera. Para el plugin de Claude Code, define `WARDEN_MIN_RELEASE_AGE` y `WARDEN_MIN_RELEASE_AGE_EXCLUDE`. Con `scan --no-launch`, y por tanto en la GitHub Action, una línea sin versión exacta recibe una nota en vez de un bloqueo: allí no se inicia nada, y de otro modo cada trabajo fallaría durante tres días tras cada publicación.

## Sin instalar nada

[warden.modelmarket.dev/pin](https://warden.modelmarket.dev/pin/) hace lo mismo en el navegador: pega una configuración o una línea de arranque y cópiala de vuelta con versiones exactas. Sirve también el trozo de configuración que imprime un README. Codex guarda sus servidores en TOML, que la página no lee: pega la línea de arranque. La configuración se queda en la página. Los nombres de los paquetes van a npm y PyPI, a los que tu lanzador pregunta de todos modos.

## La lista de paquetes maliciosos de hoy

WARDEN trae una lista, y esa lista es tan vieja como la versión publicada. HISTOR la reconstruye cada hora a partir de [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) y del [conjunto de paquetes maliciosos de Datadog](https://github.com/DataDog/malicious-software-packages-dataset) y la publica como [un solo archivo firmado](https://histor.modelmarket.dev/datasets/malware/). WARDEN la descarga como mucho cada seis horas (unos 2,4 MB) y guarda una copia en su directorio de estado.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  A["OpenSSF malicious-packages<br/>una coincidencia bloquea"] --> H["HISTOR reconstruye la lista<br/>y la firma cada hora"]
  B["conjunto de Datadog<br/>una coincidencia solo se informa"] --> H
  H --> F["un archivo, los mismos bytes para todos"]
  F -- "como mucho cada 6 horas" --> V["WARDEN comprueba la firma,<br/>el tamaño, el SHA-256 y la fecha"]
  V -- "todo correcto" --> U["se usa esta lista"]
  V -- "algo falla o no hay respuesta" --> P["se usa la última copia válida<br/>y, sin ella, la lista del paquete"]
```

- Todos descargan los mismos bytes, así que el servidor no sabe qué paquetes ejecutas.
- Se comprueban la firma (Ed25519, la clave del registro HISTOR), el tamaño y el SHA-256. No se usa un archivo sin firma, alterado, más viejo que el que ya hay o al que le falte gran parte de los paquetes conocidos.
- Sin él se usa la lista del paquete, y el informe lo dice: `malware list 2026-12-26 (not today's)`. Lo mismo ocurre con una lista firmada que lleva tres días sin renovarse.
- Los registros de Datadog están en la lista desde el 31 de diciembre de 2026. Hasta el 30 de diciembre la segunda fuente era OpenSourceMalware.com, cuyas condiciones piden una licencia para redistribuir sus registros. Cuando a la lista de hoy le faltan los registros de una fuente que la lista del paquete sí tiene, el informe la nombra: `(nothing from Datadog)`.

`--no-malware-update` se queda con la lista del paquete.

## Qué sale de tu máquina

El nombre de cada paquete de npm y PyPI va al registro del que procede, y una petición de la lista va a HISTOR. Si `.npmrc`, `uv.toml` o el entorno de la entrada nombran otro registro, WARDEN no pregunta por ese paquete al público. `WARDEN_OFFLINE=1` apaga ambas peticiones; `protect` se queda entonces sin nada con que trabajar y se detiene.

## Límites

- Esperar ayuda contra lo que otros encuentran en ese tiempo. De esos 46 paquetes, nueve tardaron dos semanas o más.
- Un arreglo también espera. Cuando una versión corrige un fallo que te afecta, nombra el paquete en `--min-release-age-exclude`.
- La fecha sujeta las dependencias, no las juzga: un paquete que ya era malicioso ese día se queda.
- Una instalación que el lanzador guardó antes en caché se compara con la lista por nombre y versión. Sus archivos y sus dependencias no se inspeccionan.
- Un paquete con antigüedad suficiente y ausente de toda lista aún puede ser malo. Las reglas para descripciones de herramientas, el archivo lock y [el guardián de flujos](flow-guard.es.md) trabajan después de esta comprobación, no en su lugar.
