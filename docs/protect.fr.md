# Vérifier le paquet avant le démarrage du serveur

> 🌐 [English](protect.md) · [Русский](protect.ru.md) · [Español](protect.es.md) · **Français** · [中文](protect.zh.md)

*Depuis la 0.45.0.*

`"command": "npx", "args": ["-y", "some-mcp"]` veut dire : exécute ce qui a été publié en dernier sous ce nom. Si quelqu'un a pris le contrôle du paquet il y a une heure, son code tourne avant qu'il y ait une description d'outil à lire, et l'examen des descriptions arrive trop tard. Une telle version garde le nom du paquet, son éditeur et souvent sa liste d'outils. Ce qui lui manque, c'est l'âge : sur 46 paquets npm avec `mcp` dans le nom qui semblent détournés, OpenSSF en avait listé 35 dans les trois jours suivant la version malveillante ([données](https://github.com/alexar76/warden/tree/main/docs/evidence/before-start-2026-12-26)).

Avant qu'un serveur démarre, WARDEN regarde donc quelle version sa ligne obtiendrait :

| Ce que trouve WARDEN | `scan`, `wrap` | Code |
|---|---|---|
| Publiée il y a moins de trois jours | pas démarrée ; `wrap` démarre la version la plus récente assez ancienne | `RELEASE_TOO_NEW`, `RELEASE_HELD_BACK` |
| Figure dans la liste du jour des paquets malveillants | pas démarrée ; si la ligne ne nomme pas de version, `wrap` démarre la plus récente assez ancienne et absente de la liste | `KNOWN_MALICIOUS_PACKAGE`, `RELEASE_HELD_BACK` |
| Le cache d'un lanceur sur cette machine contient une version de cette liste | pas démarrée : elle a été téléchargée ici et a très probablement tourné | `MALICIOUS_COPY_CACHED` |
| La version exacte a été retirée | pas démarrée | `RELEASE_REMOVED` |
| PyPI a mis le projet en quarantaine, ou npm a mis un paquet vide à sa place | pas démarrée | `RELEASE_QUARANTINED` |
| WARDEN ne peut pas savoir quel code démarrerait : une option qu'il ne connaît pas, une ligne de shell avec plusieurs lanceurs, un dépôt git sans commit | signalé, avec la raison | `RELEASE_NOT_CHECKED` |
| Personne n'a enregistré le nom | signalé : celui qui l'enregistre décide de ce que vous exécutez | `PACKAGE_NOT_FOUND` |
| Le registre n'a pas répondu | signalé ; `wrap` démarre la version du dernier démarrage | `RELEASE_AGE_UNKNOWN`, `RELEASE_REMEMBERED` |

Sont couverts `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run` et `pipx run`, y compris avec plusieurs paquets sur une ligne. WARDEN regarde aussi à travers `env …`, `cmd /c …` et `sh -c "…"`, et suit les réglages `npm_config_…` et `UV_…` de l'entrée. Un serveur lancé depuis un chemin ou Docker n'a pas de version à consulter.

Le chemin d'une ligne, de son texte au serveur en marche :

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  L["ligne de lancement<br/>npx -y some-mcp"] --> Q["WARDEN regarde quelle version elle obtiendrait<br/>npm ou PyPI · la liste du jour<br/>et les caches des lanceurs sur cette machine"]
  Q -- "plus de 3 jours,<br/>dans aucune liste" --> S["le serveur démarre"]
  Q -- "moins de 3 jours, ou<br/>dans la liste des malveillants" --> O["wrap cherche la version la plus récente<br/>assez ancienne et absente de la liste"]
  Q -- "retirée, en quarantaine, ou<br/>copie malveillante en cache" --> X["pas démarrée"]
  O -- "trouvée" --> S
  O -- "aucune, ou la ligne<br/>nomme une version exacte" --> X
  S --> T["ses outils sont lus maintenant :<br/>règles, épinglages, fichier lock"]
```

`scan` ne cherche pas d'autre version : pour lui, trop récente veut dire pas démarrée. Il nomme celle à utiliser à la place.

## Une seule commande : `protect`

```bash
npx -y @aimarket/warden@0.46.0 protect
```

Elle lit les configurations de Claude Code, Claude Desktop, Cursor, VS Code et Windsurf et affiche ce qu'elle écrirait. Rien ne change tant que vous n'ajoutez pas `--apply`. Voici ce qu'elle a écrit pour le serveur de référence le 26 décembre 2026, quand la version 2.5.1 avait 19 heures :

```text
  changed  everything
           - @modelcontextprotocol/server-everything@latest
           + --before=2026-12-23T19:02:58Z
           + @modelcontextprotocol/server-everything@2.5.0
           @modelcontextprotocol/server-everything 2.5.1 is 19 hours old, under the limit of 3 days until 2026-12-28; 2.5.0 is 8 days old.
           Its dependencies stay as they were on 2026-12-23.
```

- **La version exacte** : une version ultérieure ne tourne pas tant que vous ne l'avez pas décidé.
- **La date** retient les paquets situés en dessous. Une version exacte ne le fait pas : ses dépendances sont résolues à nouveau sur chaque nouvelle machine et après chaque nettoyage du cache. `npx --before` et `uvx --exclude-newer` ignorent tout ce qui a été publié plus tard, dans l'arbre entier. Installées deux fois avec un cache vide, les lignes écrites ont donné les mêmes paquets avec les mêmes empreintes. Les autres lanceurs n'ont pas d'option de ce genre pour une seule exécution : ils ne reçoivent que la version. La date est aussi omise là où npm attend déjà de lui-même (`min-release-age` dans `.npmrc`) : npm 11.11 à 11.15 refuse les deux ensemble.
- **Seule la ligne de lancement change.** Commentaires, ordre et mise en forme du fichier restent. `protect --undo` remet les lignes du dernier `--apply`, sauf si vous les avez modifiées depuis ; appelé de nouveau, celles du précédent. `CONFIG…`, `--project` et `--client` le limitent à ces fichiers. Un fichier en lecture seule ou qui n'est pas en UTF-8 reste tel quel et il est nommé.

Redémarrez ensuite le client. Plus tard, `protect --update` avance versions et dates jusqu'à la version la plus récente assez ancienne.

`protect --wrap --apply` écrit à la place `warden-mcp wrap` devant chaque serveur. La vérification se répète alors à chaque démarrage, la version la plus récente assez ancienne est prise d'elle-même, et les définitions des outils sont épinglées aussi. Avec la première méthode, rien ne se trouve entre le client et le serveur ; celle-ci se tient à jour seule. Les options données entrent dans la ligne, et une ligne contenant un WARDEN plus ancien passe à cette version.

| Option | Effet |
|---|---|
| `--project`, `--client NAME`, `CONFIG…` | seulement ces fichiers |
| `--min-release-age 7`, `12h` | combien attendre : jours ou heures |
| `--min-release-age-exclude NAME` | prendre la version la plus récente de ce paquet à tout âge ; `@scope/*` pour une portée |
| `--no-dependency-cutoff` | n'écrire aucune date |
| `--json` | le plan en JSON |

Code de sortie `0` : fait, ou rien à faire. `1` : un serveur ne devrait pas être démarré, ou une ligne demande une personne, y compris quand le registre n'a pas répondu. `2` : un fichier n'a pas pu être lu ou écrit, ou une autre erreur.

`scan` et `wrap` acceptent les mêmes options `--min-release-age` ; `0` y désactive l'attente. Pour le plugin Claude Code, définissez `WARDEN_MIN_RELEASE_AGE` et `WARDEN_MIN_RELEASE_AGE_EXCLUDE`. Avec `scan --no-launch`, donc dans la GitHub Action, une ligne sans version exacte reçoit une note au lieu d'un blocage : rien n'y est démarré, et sinon chaque tâche échouerait pendant trois jours après chaque publication.

## Sans rien installer

[warden.modelmarket.dev/pin](https://warden.modelmarket.dev/pin/) fait la même chose dans le navigateur : collez une configuration ou une ligne de lancement et reprenez-la avec des versions exactes. Le morceau de configuration qu'imprime un README convient aussi. Codex garde ses serveurs en TOML, que la page ne lit pas : collez la ligne de lancement. La configuration reste dans la page. Les noms de paquets vont à npm et PyPI, que votre lanceur interroge de toute façon.

## La liste du jour des paquets malveillants

WARDEN est livré avec une liste, et cette liste a l'âge de la version publiée. HISTOR la reconstruit toutes les heures à partir d'[OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) et du [jeu de paquets malveillants de Datadog](https://github.com/DataDog/malicious-software-packages-dataset) et la publie sous forme d'[un seul fichier signé](https://histor.modelmarket.dev/datasets/malware/). WARDEN la télécharge au plus toutes les six heures (environ 2,4 Mo) et en garde une copie dans son répertoire d'état.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  A["OpenSSF malicious-packages<br/>une correspondance bloque"] --> H["HISTOR reconstruit la liste<br/>et la signe toutes les heures"]
  B["jeu de Datadog<br/>une correspondance est seulement signalée"] --> H
  H --> F["un fichier, les mêmes octets pour tous"]
  F -- "au plus toutes les 6 heures" --> V["WARDEN vérifie la signature,<br/>la taille, le SHA-256 et la date"]
  V -- "tout est bon" --> U["cette liste est utilisée"]
  V -- "un défaut, ou pas de réponse" --> P["la dernière bonne copie est utilisée,<br/>à défaut la liste du paquet"]
```

- Tout le monde télécharge les mêmes octets : le serveur n'apprend pas quels paquets vous exécutez.
- La signature (Ed25519, la clé du journal HISTOR), la taille et le SHA-256 sont vérifiés. Un fichier non signé, altéré, plus ancien que celui déjà présent, ou auquel manque une grande partie des paquets connus n'est pas utilisé.
- Sans lui, la liste du paquet sert, et le rapport le dit : `malware list 2026-12-26 (not today's)`. Il en va de même d'une liste signée qui n'a pas été renouvelée depuis trois jours.
- Les enregistrements de Datadog sont dans la liste depuis le 31 décembre 2026. Jusqu'au 30 décembre, la seconde source était OpenSourceMalware.com, dont les conditions demandent une licence pour redistribuer ses enregistrements. Quand il manque à la liste du jour les enregistrements d'une source que la liste du paquet contient, le rapport la nomme : `(nothing from Datadog)`.

`--no-malware-update` s'en tient à la liste du paquet.

## Ce qui quitte votre machine

Le nom de chaque paquet npm et PyPI va au registre dont il provient, et une requête pour la liste va à HISTOR. Si `.npmrc`, `uv.toml` ou l'environnement de l'entrée nomment un autre registre, WARDEN n'interroge pas le registre public au sujet de ce paquet. `WARDEN_OFFLINE=1` coupe les deux requêtes ; `protect` n'a alors plus rien sur quoi travailler et s'arrête.

## Limites

- Attendre protège de ce que d'autres trouvent pendant ce temps. Sur ces 46 paquets, neuf ont pris deux semaines ou plus.
- Un correctif attend aussi. Quand une version ferme une faille qui vous concerne, nommez le paquet dans `--min-release-age-exclude`.
- La date retient les dépendances, elle ne les juge pas : un paquet déjà malveillant ce jour-là reste.
- Une installation que le lanceur a mise en cache plus tôt est comparée à la liste par nom et version. Ses fichiers et ses dépendances ne sont pas inspectés.
- Un paquet assez ancien et absent de toute liste peut quand même être mauvais. Les règles pour les descriptions d'outils, le fichier lock et [le garde des flux](flow-guard.fr.md) agissent après cette vérification, pas à sa place.
