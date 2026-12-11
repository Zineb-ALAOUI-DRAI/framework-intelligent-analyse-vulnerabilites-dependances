# Documentation technique — Framework d'analyse et de priorisation des vulnérabilités de dépendances

> Comment le framework fonctionne *réellement*, en interne : comment l'atteignabilité
> et l'exposition sont détectées, comment le score est calculé, comment les alertes
> sont générées. Ce document décrit l'implémentation, fichier par fichier.

---

## 1. Le problème et l'idée directrice

Un scanner de dépendances classique s'arrête à un constat : « telle dépendance est présente et porte telle CVE ». Cela produit des centaines d'alertes, dont la plupart ne sont pas exploitables en pratique. Le framework ajoute deux dimensions que les scanners ignorent :

1. **L'atteignabilité (Reachability)** : le code vulnérable est-il *réellement appelé* par l'application ?
2. **L'exposition (Exposure)** : le chemin qui y mène est-il *accessible à un attaquant* ?

On distingue donc quatre états bien différents :

| Notion | Signification |
|---|---|
| *Dependency present* | la dépendance est dans la SBOM |
| *Vulnerable dependency* | elle porte une CVE connue |
| *Reachable vulnerability* | un chemin d'appel mène au code vulnérable |
| *Unreachable vulnerability* | aucun chemin identifié n'y mène |

Le score final croise **gravité × atteignabilité × exposition**, pour que l'équipe traite d'abord ce qui est à la fois grave, atteignable et exposé.

---

## 2. Architecture et flux de données

Le pipeline enchaîne 7 étapes, chacune écrivant ses résultats dans une base (SQLite par défaut, MySQL en option) :

```
SBOM (CycloneDX)                    [1] Ingestion         -> table components, dependencies
   |
Scanners / OSV                      [2] Vulnérabilités     -> table vulnerabilities
   |
Bytecode (javap)                    [3] Atteignabilité     -> table reachability_results
   |
Sources contrôleurs (Spring)        [4] Exposition         -> table endpoints
   |
Croisement                          [5] Scoring            -> table risk_scores
   |
Comparaison à l'état précédent      [6] Alertes            -> table alerts
   |
Planification                       [7] Surveillance       -> table monitoring_runs
```

Pile technique : **Python 3.10+**, **FastAPI** (API + dashboard), **SQLAlchemy 2.0** (ORM), **javap** (JDK, pour le bytecode). Chaque étape est un module sous `app/modules/`, et un script CLI correspondant sous `scripts/`.

---

## 3. SBOM et clé de corrélation (PURL)

**Fichier : `app/modules/sbom/`**

La SBOM au format **CycloneDX** (`target/bom.json`, générée par le plugin Maven officiel) est parsée par `cyclonedx_parser.py`. Chaque composant est normalisé autour de son **PURL** (Package URL), par ex. :

```
pkg:maven/org.apache.commons/commons-text@1.9
```

Le PURL est la **clé de corrélation** de tout le framework : c'est lui qui relie un composant de la SBOM, un avis de vulnérabilité (OSV), une entrée du catalogue de méthodes vulnérables, et un résultat d'atteignabilité. `purl.py` extrait les coordonnées (group, name, version) et le graphe `dependencies` (arêtes parent→enfant) est conservé pour tracer les dépendances transitives.

---

## 4. Détection des vulnérabilités

**Fichier : `app/modules/vulnerability/`**

Deux sources alimentent la table `vulnerabilities` :

- **OSV** (`osv_client.py`) : interrogation de `api.osv.dev/v1/query` par composant (écosystème Maven + nom + version). Le client gère des **retries** et un transport injectable (pour les tests hors-ligne) ; `vulnerability_service.py` encapsule chaque appel dans un `try/except` et compte les échecs, pour qu'une coupure réseau n'interrompe pas le pipeline.
- **Scanners externes** (optionnels) : Trivy et OWASP Dependency-Check, dont les rapports sont normalisés (`trivy_parser.py`, `dependency_check_parser.py`, `normalizer.py`).

La corrélation (`correlation.py`) rapproche chaque avis du composant correspondant **par PURL**. On conserve une ligne par (composant × CVE × source), avec le score CVSS, la sévérité, l'EPSS et le statut CISA KEV quand ils sont disponibles.

---

## 5. Atteignabilité (Reachability) — le cœur technique

**Fichiers : `app/modules/reachability/`**

### 5.1 Principe

Savoir si le code vulnérable est *appelé* suppose de reconstruire le **graphe d'appels** de l'application et de vérifier s'il existe un chemin d'un point d'entrée jusqu'à la méthode vulnérable (le « sink »).

### 5.2 Graphe d'appels via `javap`

**Fichier : `call_graph.py`**

Plutôt que d'intégrer un moteur lourd (SootUp, WALA — Maven Central étant injoignable depuis le conteneur), on exploite `javap`, fourni par tout JDK :

```
javap -p -c -classpath <classes> <FQCN...>
```

`javap -c` désassemble le bytecode. On lit les lignes d'instruction `invoke*` (`invokevirtual`, `invokestatic`, `invokeinterface`…), chacune portant en commentaire la cible résolue :

```
12: invokevirtual #7  // Method org/apache/commons/text/StringSubstitutor.replace:(...)...
```

La fonction `parse_javap_output()` extrait, par expression régulière (`_INVOKE_RE`), le triplet **(classe appelante, méthode appelante, nœud appelé)**. Un **nœud** est la chaîne `"classe.méthode"` (la surcharge est ignorée — suffisant pour un prototype). `_CLASS_RE` et `_METHOD_RE` suivent la classe et la méthode courantes au fil du désassemblage.

`build_call_graph_from_classes()` applique cela à toutes les classes `.class` de l'application (filtrées par `package_prefix`, ex. `com.vulnshop`) et renseigne :
- `edges` : nœud appelant → ensemble des nœuds appelés ;
- `app_methods` : les méthodes définies dans l'application ;
- `external_classes` : les classes de librairies effectivement appelées par l'application.

C'est une analyse de type **CHA** (Class Hierarchy Analysis) simplifiée : elle ne résout pas finement le dispatch virtuel, limite assumée et documentée.

### 5.3 Points d'entrée

**Fichier : `analyzer.py`** — `_entry_points()`

Les points d'entrée sont les méthodes de l'application dont le nœud correspond à la regex `\.controller\.` (les handlers des contrôleurs Spring). C'est de là que part la recherche de chemin.

### 5.4 Catalogue des méthodes vulnérables (sinks)

**Fichier : `vulnerable_methods.py`**

Une CVE ne désigne pas directement la méthode fautive ; il faut la déduire des avis et des commits de correctif. Le catalogue `CATALOG` matérialise, pour chaque CVE connue du périmètre, le **sink** = (classe pleinement qualifiée, méthodes d'API). Exemples :

- `CVE-2022-42889` (Text4Shell) → `org.apache.commons.text.StringSubstitutor` : `replace`, `createInterpolator`, `replaceIn`
- `CVE-2022-1471` (SnakeYAML) → `org.yaml.snakeyaml.Yaml` : `load`, `loadAs`, `loadAll`

`sink_index()` construit un index `(classe, méthode) → CVE` pour un test d'appartenance en O(1). L'ensemble `DYNAMIC_SINKS` recense les sinks à **déclenchement dynamique** (ex. Log4Shell via JNDI) : atteints, ils sont classés `INCOMPLETE` plutôt que `REACHABLE`.

### 5.5 Atteignabilité directe

`analyze()` fait un **BFS** sur les arêtes internes à l'application depuis les points d'entrée (`_bfs_parents`), puis, pour chaque méthode d'application atteinte, inspecte ses appels directs : si l'un d'eux est un sink catalogué, la CVE est `REACHABLE` et le chemin le plus court est conservé. C'est l'analyse « app-only » : elle voit `App → sink`, mais pas ce qui se passe *à l'intérieur* des librairies.

### 5.6 Atteignabilité transitive (whole-program)

C'est l'apport majeur. Une faille peut être atteinte via une chaîne `App → LibA → LibB → LibC.vulnérable()` : la librairie A appelle B qui appelle le sink. L'analyse app-only rate ce cas.

**Classe `FatJarWorld` (`call_graph.py`)** donne accès au bytecode de *tout* le fat-jar Spring Boot :
- extrait les classes de l'application (`BOOT-INF/classes/`) **et** toutes les dépendances (`BOOT-INF/lib/*.jar`) dans un répertoire temporaire ;
- construit un **classpath** unique (app + toutes les libs) et l'ensemble `lib_classes` (les FQCN présents dans les librairies, pour savoir ce qui est désassemblable) ;
- `disassemble(classes)` lance `javap` sur un **lot** de classes (un seul sous-processus par lot).

**Fonction `search_transitive()` (`analyzer.py`)** fait un **BFS par niveaux** depuis les points d'entrée :

1. Pour les nœuds du niveau courant, on identifie les classes de **librairie** pas encore désassemblées (présentes dans `lib_classes`, hors package applicatif).
2. On les désassemble **toutes en une fois** (`disassemble`), on ajoute leurs arêtes au graphe.
3. On détecte les sinks parmi les nœuds du niveau ; pour chacun on reconstruit le **chemin d'appel complet** (`_path_to`), direct ou transitif.
4. On passe au niveau suivant (les appelés non encore visités).

L'exploration est **bornée** par `max_classes` (défaut 2500) pour contenir le coût de `javap`. Si la borne est atteinte, les sinks non atteints sont déclarés `INCOMPLETE` (analyse partielle) et non `NOT_REACHED` — pour rester honnête. Le regroupement des appels `javap` par niveau évite un sous-processus par classe.

### 5.7 Les quatre états, et comment ils sont décidés

| État | Décidé quand… |
|---|---|
| `REACHABLE` | un chemin d'appel (direct ou transitif) relie un point d'entrée au sink |
| `NOT_REACHED` | la dépendance est présente mais aucun chemin n'atteint le sink (et l'exploration n'a pas été tronquée) |
| `INCOMPLETE` | sink à déclenchement dynamique (`DYNAMIC_SINKS`), **ou** exploration bornée par `max_classes` |
| `UNKNOWN` | composant utilisé mais méthode vulnérable non cataloguée, ou information insuffisante |

> `NOT_REACHED` **n'est jamais une preuve d'innocuité** : l'analyse statique ne couvre pas la réflexion ni les appels dynamiques. C'est un signal de priorité, pas une garantie.

### 5.8 Atteignabilité au niveau composant

`component_usage_from_jar()` inspecte chaque `BOOT-INF/lib/*.jar` et marque un composant `app_reachable = True` si au moins une de ses classes figure parmi les classes appelées (`external_classes`, enrichies pendant l'analyse transitive). Une dépendance transitive **jamais appelée** devient ainsi `app_reachable = False`, ce qui, dans le scoring, bascule son état de `UNKNOWN` vers `NOT_REACHED` (voir `_fallback_state` dans `risk_service.py`) et réduit le nombre d'`UNKNOWN`.

---

## 6. Exposition (Exposure)

**Fichiers : `app/modules/exposure/`**

### 6.1 Détection des endpoints

**Fichier : `endpoint_analyzer.py`**

On analyse les sources `.java` des contrôleurs. Pour chaque annotation de mapping Spring — `@GetMapping`, `@PostMapping`, `@PutMapping`, `@DeleteMapping`, `@PatchMapping`, `@RequestMapping` (regex `_MAPPING_RE`) — on extrait :
- le **chemin** : premier littéral chaîne du bloc d'annotation, combiné au **préfixe de classe** (un `@RequestMapping` au niveau du contrôleur, repéré par `_CLASS_MAPPING_RE`) via `_join()` ;
- la **méthode HTTP** : déduite du type de mapping, ou de `RequestMethod.X` pour un `@RequestMapping` ;
- le **handler** : la méthode Java qui suit l'annotation (`_METHOD_DECL_RE`), rattachée à sa classe pleinement qualifiée (package + classe).

Un chemin commençant par `/admin` positionne `admin_path = True` (pour signaler une zone d'administration sans contrôle).

### 6.2 Classification du contrôle d'accès — *sur quoi on se base*

**Fichier : `security_analyzer.py`**

C'est ici que se décide « public / authentifié / interne ». Deux mécanismes complémentaires :

**a) Configuration Spring Security** — `parse_spring_security()` + `access_for_path()`
On lit les règles `requestMatchers("/chemin")…` / `antMatchers(...)` (regex `_SPRING_RULE_RE`) et on associe le verdict :

| Règle Spring Security | Niveau attribué |
|---|---|
| `.permitAll()` | `PUBLIC_UNAUTHENTICATED` |
| `.authenticated()` | `AUTHENTICATED` |
| `.hasRole(...)` / `.hasAnyRole(...)` / `.hasAuthority(...)` | `ROLE_RESTRICTED` |
| `.denyAll()` | (bloqué) |

Le motif du matcher est transformé en regex (`**` → `.*`, `*` → `[^/]*`) pour tester si le chemin de l'endpoint est couvert.

**b) Garde « maison » dans le contrôleur** — `detect_controller_guard()`
Si aucune règle de framework ne couvre le chemin, on cherche dans le code du contrôleur un contrôle d'accès applicatif (regex `_GUARD_RE`) : lecture de `HttpSession` / `getSession`, test d'un attribut `getAttribute("user"|"role"|"admin"|"auth")`, mot-clé `role` / `isAdmin`, `SecurityContext`, ou annotations `@PreAuthorize` / `@Secured`. Détecté → `SESSION_GUARDED`, avec une note « à vérifier endpoint par endpoint » (ce contrôle n'étant pas appliqué uniformément par un framework).

Sinon → `PUBLIC_UNAUTHENTICATED` (et si `admin_path`, une note signale l'anomalie : zone d'admin sans contrôle).

Les niveaux possibles sont donc : `PUBLIC_UNAUTHENTICATED`, `AUTHENTICATED`, `ROLE_RESTRICTED`, `SESSION_GUARDED`, `INTERNAL` (code atteint seulement par des chemins non-HTTP / internes — aucun endpoint n'y mène), `UNKNOWN`.

### 6.3 Corrélation exposition × atteignabilité

**Fichier : `exposure_service.py`** — `correlate_exposure()`

On rattache chaque résultat d'atteignabilité à son/ses endpoint(s) (jointure `handler == entry_point`), puis `_exposure_level()` croise l'état d'atteignabilité et le contrôle d'accès en un niveau lisible :

| Atteignabilité | Accès | Niveau d'exposition |
|---|---|---|
| `NOT_REACHED` | — | **FAIBLE** |
| `REACHABLE` | public | **ÉLEVÉE** |
| `REACHABLE` | session | **MOYENNE** |
| `INCOMPLETE` | public | **MOYENNE** |
| autre | — | **INDÉTERMINÉE** |

Quand une même CVE touche plusieurs endpoints, `_access_by_cve()` (dans `risk_service.py`) retient le **plus exposé** via un rang `_ACCESS_RANK` (`PUBLIC`=3 > `ROLE`/`AUTH`/`SESSION`=2 > `INTERNAL`=1 > `UNKNOWN`=0).

---

## 7. Scoring du risque

**Fichier : `app/modules/risk/risk_engine.py`** — valeurs exactes du moteur.

**Score = CVSS (0-40) + Atteignabilité (0-30) + Exposition (0-30)**, puis modificateurs.

**Gravité CVSS** (`cvss_points`) :

| CVSS | Points |
|---|---|
| ≥ 9,0 | 40 |
| 7,0 – 8,9 | 30 |
| 4,0 – 6,9 | 15 |
| < 4,0 | 5 |
| inconnu | 15 |

Si le CVSS numérique manque, on retombe sur la sévérité (`_SEVERITY_TO_SCORE` : CRITICAL=9.5, HIGH=7.5, MEDIUM=5.0, LOW=2.0).

**Atteignabilité** (`_REACH_POINTS`) : `REACHABLE`=30 · `INCOMPLETE`=15 · `UNKNOWN`=15 · `NOT_REACHED`=5.

**Exposition** (`_EXPO_POINTS`) : `PUBLIC_UNAUTHENTICATED`=30 · `ROLE_RESTRICTED`/`AUTHENTICATED`/`SESSION_GUARDED`=20 · `INTERNAL`=10 · `UNKNOWN`=15.

**Modificateurs** :
- **EPSS ≥ 0,5** (probabilité d'exploitation à 30 jours) → **+10** (plafonné à 100) ;
- **CISA KEV** (faille activement exploitée) → la priorité est **relevée au minimum à HIGH**, quel que soit le score.

**Seuils de priorité** (`_THRESHOLDS`) : ≥ 80 → **CRITICAL** · ≥ 60 → **HIGH** · ≥ 35 → **MEDIUM** · sinon **LOW**.

Chaque score persiste avec son `rationale` (texte détaillant le calcul) et la décomposition en points (`cvss_points`, `reachability_points`, `exposure_points`), ce qui alimente la section « preuve » du dashboard et le PDF.

**Exemple — Log4Shell** : CVSS 10 (+40) + `INCOMPLETE` (+15, car JNDI dynamique) + `PUBLIC` (+30) = **85/100 → CRITICAL**, maintenu au moins HIGH par KEV.

---

## 8. Alertes

**Fichier : `app/modules/alerts/`**

`sync_alerts()` compare l'état courant des risques à l'état déjà enregistré (table `alerts`) et déclenche une notification sur **changement d'état réel** :

| Déclencheur | Condition |
|---|---|
| **Nouvelle** (`NEW`) | une CVE ≥ seuil (HIGH par défaut) non suivie apparaît |
| **Risque en hausse** (`RISE`) | le score d'une alerte ouverte augmente |
| **Réouverture** (`REOPENED`) | une CVE `RESOLVED` réapparaît |
| **Résolution** (`RESOLVED`) | la CVE passe sous le seuil ou disparaît |

**Clé de déduplication** : `PURL::CVE` (une alerte = un couple composant+CVE). Une CVE connue, inchangée ou en baisse → mise à jour **silencieuse**, pas de notification (anti-renotification). Le drapeau `post_deployment` marque les alertes nées pendant la surveillance (après déploiement).

**Canaux** (`notifications.py`) : `ConsoleNotifier` (défaut), `EmailNotifier` (SMTP, multipart texte + HTML), `SlackNotifier` (webhook) ; `build_notifier()` lit `NOTIFY_CHANNEL`. Pour éviter un flot de mails, le **mode digest** (`_flush`) regroupe toutes les alertes d'une analyse en **un seul message** HTML (`email_templates.py`), groupé par criticité.

---

## 9. Surveillance

**Fichiers : `app/modules/monitoring/`, `scripts/monitor.py`**

Deux moments distincts :

- **`run_pipeline.py`** : l'analyse **complète** (étapes 2→7). À relancer après un build (nouveau `.jar` / `bom.json`), car la reachability et l'exposition dépendent du code.
- **`monitor.py --once`** : la **surveillance**. `rescan_all()` reprend les SBOM déjà en base, **réinterroge OSV** (de nouvelles CVE sont publiées chaque jour), **re-score**, et alerte sur les changements — sans recalculer l'atteignabilité (le code n'a pas changé). C'est ce qui capte une **CVE qui monte** sur du code déjà déployé. Lançable en boucle (`--hours N`, via APScheduler, import paresseux) ou en passage unique pour le Planificateur de tâches / cron.

---

## 10. Restitution : dashboard et PDF

**Fichiers : `app/main.py` (API FastAPI), `app/static/dashboard.html`, `app/modules/reporting/pdf_report.py`**

- **Dashboard** : page unique servie à `/dashboard`, alimentée par des endpoints JSON (`/api/sboms/{id}/risk`, `/exposure`, `/reachability`, `/alerts`, `/monitoring`). Chaque ligne du Classement se **déplie** pour montrer la preuve : méthode visée, **chemin d'appel réel** (reconstruit à l'étape 5), endpoint exposé, calcul du score, plus un résumé en langage clair.
- **PDF** : `pdf_report.py` (fpdf2, pur Python) génère soit le **rapport complet** (`export_pdf`), soit la **fiche d'un seul risque** (`export_finding_pdf`), exposés par `/api/sboms/{id}/report-full` et `/api/sboms/{id}/report?cve=…`. Le PDF reprend les preuves de la base et une méthodologie ciblée sur les verdicts de la vulnérabilité.

---

## 11. Limites assumées

- **Analyse statique CHA** : pas de résolution fine du dispatch virtuel ; la réflexion, les proxies dynamiques, l'injection de dépendances et les `ServiceLoader` échappent au graphe → d'où l'état `INCOMPLETE` plutôt qu'un faux `NOT_REACHED`, et le principe « `NOT_REACHED` ≠ innocuité ».
- **Catalogue de sinks** limité aux CVE documentées : une CVE hors catalogue sur un composant utilisé reste `UNKNOWN` (jamais écartée à tort).
- **Exposition** basée sur l'analyse des sources contrôleurs et de la config Spring Security : un contrôle d'accès exotique ou appliqué ailleurs (filtre, gateway) peut être sous-estimé → d'où la note « à vérifier » sur `SESSION_GUARDED`.
- **Exploration transitive bornée** (`max_classes`) : sur un très gros graphe, une partie est déclarée `INCOMPLETE`.

Ces limites sont explicites par conception : le framework **priorise**, il ne remplace pas une revue de sécurité.
