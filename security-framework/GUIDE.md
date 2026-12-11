# Guide complet — Framework d'analyse et de priorisation des vulnérabilités des dépendances

> SBOM · Reachability · Exposure · Priorisation du risque · Alerting continu
> Application cible : **VulnShop** (Spring Boot volontairement vulnérable).
> Framework : **Python / FastAPI / SQLAlchemy** (SQLite en POC, MySQL en cible).

---

## 1. À quoi sert ce projet (en une page)

Les scanners classiques (OWASP Dependency-Check, Trivy) répondent à **une seule
question** : *« une de mes dépendances contient-elle une CVE connue ? »*. Ils
produisent des centaines d'alertes, dont la plupart ne sont **pas réellement
exploitables** dans le contexte de l'application → fatigue d'alerte, priorisation
impossible.

Ce framework ajoute les **trois dimensions manquantes** pour transformer une
détection binaire en **risque priorisé** :

1. **Présence** — la CVE est-elle là ? (SBOM + OSV/NVD + scanners)
2. **Atteignabilité (Reachability)** — le code vulnérable est-il **réellement
   appelé** par l'application ?
3. **Exposition (Exposure)** — un attaquant peut-il **y accéder**, et sous
   quelles conditions (endpoint public, authentifié…) ?

Puis il **combine** ces signaux en un **score /100** et une **priorité**, lève des
**alertes** (email/Slack), et **surveille en continu** pour détecter une CVE
publiée **après le déploiement** (sans nouveau commit).

**Exemple concret, prouvé sur VulnShop :** Log4Shell (CVSS 10, la plus
« effrayante ») est classé **sous** Text4Shell et la faille jxpath, parce que son
atteignabilité est incomplète et son endpoint protégé par session. C'est
exactement la priorisation contextuelle que les scanners ne font pas.

---

## 2. Le flux de données (pipeline)

```
  vulnshop (cible)                         security-framework (analyse)
  ┌───────────────┐
  │ pom.xml, src/ │
  │ target/       │
  └──────┬────────┘
         │ mvn (CycloneDX) + Trivy/Dependency-Check
         ▼
  SBOM + rapports scanners
         │ import (CLI / API)
         ▼
  ① SBOM Parser ───────► composants + PURL + graphe            (Phase 2)
  ② Vulnerability Engine ─ OSV + NVD, corrélation par PURL      (Phase 3)
  ③ Reachability Engine ─ graphe d'appels (javap) → chemins     (Phase 4)
  ④ Exposure Engine ───── endpoints Spring + contrôle d'accès   (Phase 5)
  ⑤ Risk Engine ───────── CVSS + reachability + exposure → /100 (Phase 6)
  ⑥ Alert Manager ─────── création / dédup / cycle de vie       (Phase 7)
  ⑦ Monitoring ────────── re-scan périodique → post-déploiement (Phase 7)
         │
         ▼
  Email / Slack / Dashboard
```

Tout passe par **une base de données** partagée : chaque étape lit ce que la
précédente a écrit. La clé qui relie tout est le **PURL**.

---

## 3. Deux concepts fondateurs

### 3.1 La SBOM (Software Bill of Materials)
C'est la **liste d'ingrédients** de l'application : chaque dépendance (directe ou
transitive) avec son nom, sa version, son identifiant et ses relations. Format
retenu : **CycloneDX** (JSON). Générée par le plugin Maven officiel :
```
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom   →  target/bom.json
```
Une SBOM CycloneDX contient : `metadata` (le composant cible), `components` (les
dépendances), et `dependencies` (le **graphe** des relations). Le framework lit ce
fichier, pas le `pom.xml` directement.

### 3.2 Le PURL (Package URL) — la clé de corrélation
Exemple : `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`
Décomposé en : type=`maven`, namespace(groupId)=`org.apache.logging.log4j`,
nom=`log4j-core`, version=`2.14.1`.

Le framework calcule une forme canonique appelée **coordinates**
(`pkg:maven/<group>/<name>@<version>`, sans les qualifiers). **C'est elle qui sert
de clé de jointure** entre : un composant de la SBOM, un résultat de scanner, un
avis OSV/NVD, un résultat de reachability et un score de risque. Sans PURL cohérent,
rien ne se relie.

---

## 4. Rôle de chaque fichier

### 4.1 Racine `security-framework/`
| Fichier | Rôle |
|---|---|
| `requirements.txt` | Dépendances Python (FastAPI, SQLAlchemy, PyMySQL, APScheduler…). |
| `.env.example` | Modèle de configuration (base de données, canal d'alerte, SMTP/Slack, clé NVD). À copier en `.env`. |
| `.gitignore` | Ignore `.env`, `*.db`, `__pycache__`, `.venv`… (les secrets ne sont jamais committés). |
| `README.md` | Démarrage rapide + liste des commandes par phase. |

### 4.2 `app/` — le cœur
| Fichier | Rôle |
|---|---|
| `app/__init__.py` | Charge automatiquement le `.env` au premier import (sans dépendance). Un `set`/`$env:` explicite reste prioritaire. |
| `app/config.py` | Lecture centralisée des réglages (DATABASE_URL, OSV_API_URL, NVD_API_KEY). |
| `app/main.py` | **API FastAPI** : tous les endpoints REST + sert le **dashboard** (`/dashboard`). |
| `app/db/base.py` | Création du moteur SQLAlchemy et des sessions ; `init_db()` crée les tables. MySQL ou SQLite selon `DATABASE_URL`. |
| `app/db/models.py` | **Le schéma** : 10 tables (voir §9). |

### 4.3 `app/modules/sbom/` — Phase 2
| Fichier | Rôle |
|---|---|
| `purl.py` | Parse et normalise les PURL ; produit les *coordinates* (clé de corrélation). |
| `schemas.py` | Modèle en mémoire de la SBOM parsée (dataclasses) + statistiques. |
| `cyclonedx_parser.py` | Lit un `bom.json` CycloneDX (1.4/1.5/1.6) : métadonnées, composants, graphe. Émet des **avertissements de qualité** (graphe absent, PURL manquant…). |
| `sbom_service.py` | Enregistre la SBOM en base, **versionnée par hash** (réimporter le même fichier ne crée pas de doublon). |

### 4.4 `app/modules/scanners/` — Phase 3 (sources scanners)
| Fichier | Rôle |
|---|---|
| `trivy_parser.py` | Lit un rapport **Trivy** JSON → modèle commun. |
| `dependency_check_parser.py` | Lit un rapport **OWASP Dependency-Check** JSON → modèle commun. |
| `normalizer.py` | Agrège les sorties des scanners sans les fusionner. |

### 4.5 `app/modules/vulnerability/` — Phase 3 (détection)
| Fichier | Rôle |
|---|---|
| `schemas.py` | `NormalizedVulnerability` : modèle commun à **toutes** les sources (Trivy, DC, OSV, NVD). |
| `http.py` | Client HTTP minimal (stdlib) ; transport injectable (tests hors-ligne) ; timeout. |
| `osv_client.py` | Interroge **OSV** par (nom Maven, version). Réessais en cas de coupure réseau. Voie **principale**. |
| `nvd_client.py` | Interroge **NVD** pour enrichir le CVSS/description (clé API optionnelle). |
| `correlation.py` | Relie chaque vulnérabilité au bon composant **par PURL**. |
| `vulnerability_service.py` | Orchestration : OSV sur chaque composant Maven → corrélation → persistance (une ligne par **composant × CVE × source**). Résilient (un composant injoignable est ignoré, pas de crash). |

### 4.6 `app/modules/reachability/` — Phase 4
| Fichier | Rôle |
|---|---|
| `schemas.py` | `ReachabilityResult` + les 4 états (REACHABLE / NOT_REACHED / UNKNOWN / INCOMPLETE). |
| `vulnerable_methods.py` | **Catalogue** : pour chaque CVE connue, la (classe, méthode) vulnérable = le *sink*. À enrichir. |
| `call_graph.py` | Construit le **graphe d'appels** à partir du bytecode via **`javap`** (JDK). Détecte aussi quelles dépendances sont réellement **appelées** (atteignabilité niveau composant). |
| `analyzer.py` | Parcours (BFS) depuis les **endpoints** jusqu'aux sinks → chemins d'appels + qualification. |
| `reachability_service.py` | Lance l'analyse, qualifie chaque composant (`app_reachable`), persiste. |

### 4.7 `app/modules/exposure/` — Phase 5
| Fichier | Rôle |
|---|---|
| `schemas.py` | `Endpoint`, niveaux d'exposition (ÉLEVÉE/MOYENNE/FAIBLE/INDÉTERMINÉE), contrôles d'accès. |
| `endpoint_analyzer.py` | Extrait les endpoints des contrôleurs (`@GetMapping`, `@PostMapping`, `@RequestMapping`…). |
| `security_analyzer.py` | Qualifie le **contrôle d'accès** (public, gardé par session, Spring Security si présent). |
| `exposure_service.py` | Stocke les endpoints ; **croise exposition × atteignabilité** (jointure sur le handler). |

### 4.8 `app/modules/risk/` — Phase 6
| Fichier | Rôle |
|---|---|
| `risk_engine.py` | **Le barème** : calcule le score /100 et la priorité (voir §6). Fonction pure, testable. |
| `risk_service.py` | Agrège (vulnérabilités + reachability + exposure) par (composant, CVE), calcule, persiste. |

### 4.9 `app/modules/alerts/` — Phase 7
| Fichier | Rôle |
|---|---|
| `notifications.py` | Canaux : **console** (défaut), **email** (SMTP), **Slack** (webhook). Choisi par `NOTIFY_CHANNEL`. |
| `alert_service.py` | Crée/actualise les alertes, **déduplique**, gère le cycle de vie, notifie **uniquement** sur changement. |

### 4.10 `app/modules/monitoring/` — Phase 7
| Fichier | Rôle |
|---|---|
| `monitoring_service.py` | Re-scanne les SBOM enregistrées (OSV → risque → alertes) ; marque les détections **post-déploiement** ; journalise chaque passage. |
| `scheduler.py` | Planificateur APScheduler (mode démon). Import paresseux : `--once` n'en a pas besoin. |

### 4.11 `app/static/dashboard.html`
Tableau de bord web (servi par FastAPI) : KPI, graphiques (donut/jauge/barres),
classement du risque, exposition, alertes, surveillance. **Sans dépendance front**
(SVG inline) → fiable et hors-ligne.

### 4.12 `scripts/` — les commandes
| Script | Rôle |
|---|---|
| `ingest_sbom.py` | Importer / parser une SBOM. |
| `scan_vulnerabilities.py` | Détection OSV + ingestion rapports scanners. |
| `analyze_reachability.py` | Analyse d'atteignabilité (call graph). |
| `analyze_exposure.py` | Extraction endpoints + croisement exposition. |
| `score_risk.py` | Calcul du score et du classement. |
| `run_pipeline.py` | **Tout le pipeline** + décision CI (SUCCESS/WARNING/FAILURE). |
| `monitor.py` | Surveillance continue (`--once` ou `--hours N`). |
| `test_notify.py` | Envoie une notification de test (vérifier email/Slack). |

### 4.13 `tests/`
28 tests (pytest) couvrant parser SBOM/PURL, scanners, OSV, corrélation,
reachability, exposition, risque, alertes.

---

## 5. Comment fonctionne chaque phase

### Phase 2 — SBOM
Le parser lit `bom.json`, extrait chaque composant (nom, version, PURL, scope,
licences) et le **graphe de dépendances**. Il calcule les *coordinates* PURL et
stocke le tout, versionné par **hash du fichier** (pour suivre l'évolution dans le
temps). S'il manque le graphe (SBOM d'un script maison), un avertissement le
signale — la reachability exige la SBOM du plugin officiel.

### Phase 3 — Détection des vulnérabilités
Pour chaque composant Maven, le framework interroge **OSV** avec la version
exacte : OSV ne renvoie que les avis qui **affectent** cette version (pas de
matching de plages à faire). Chaque avis est normalisé (`NormalizedVulnerability` :
CVE, sévérité, CVSS, version corrigée, références) puis **corrélé au composant par
PURL**. On peut aussi ingérer les rapports **Trivy** et **Dependency-Check** : on
conserve **une ligne par source** (on ne fusionne pas les scores — deux scanners
peuvent diverger).

### Phase 4 — Atteignabilité (Reachability)
1. **Catalogue** (`vulnerable_methods.py`) : pour chaque CVE, la méthode « sink »
   (ex. `CVE-2022-42889 → StringSubstitutor.replace`).
2. **Graphe d'appels** : `javap -p -c` désassemble le bytecode de l'application ;
   on lit les instructions `invoke*` → arêtes *appelant → appelé*.
3. **Parcours** : depuis les **points d'entrée** (méthodes des contrôleurs), on
   cherche un chemin jusqu'à un sink. Trouvé → **REACHABLE** (+ le chemin complet).
4. **Atteignabilité niveau composant** : on regarde si l'application appelle **au
   moins une classe** de chaque dépendance (via le fat-jar `BOOT-INF/lib/`). Si une
   dépendance n'est **jamais appelée** → **NOT_REACHED** (au lieu d'UNKNOWN). C'est
   ce qui élimine la majorité des UNKNOWN (les transitives inutilisées).

### Phase 5 — Exposition (Exposure)
On extrait les **endpoints** (méthode HTTP + chemin + handler) des contrôleurs, on
qualifie leur **contrôle d'accès** (public, gardé par session, ou règle Spring
Security), puis on **croise avec l'atteignabilité** : pour chaque faille
atteignable, on retrouve l'endpoint d'où part le chemin et on en déduit un
**niveau d'exposition**.

### Phase 6 — Priorisation du risque
Voir §6 (le barème détaillé).

### Phase 7 — Alertes & surveillance
Voir §7 et §8.

---

## 6. Les métriques — sens exact et calcul

### 6.1 Le score de risque (/100)
`score = points CVSS + points Reachability + points Exposure` (plafonné à 100).

**a) Points CVSS (0–40)** — sévérité intrinsèque de la faille :
| CVSS | Points |
|---|---|
| < 4 | 5 |
| 4 à < 7 | 15 |
| 7 à < 9 | 30 |
| ≥ 9 | 40 |

Si le score CVSS numérique est absent, on retombe sur le **label de sévérité** :
CRITICAL→9.5, HIGH→7.5, MEDIUM→5, LOW→2. Si rien n'est connu → **15** (valeur
médiane).

**b) Points Reachability (0–30)** — le code vulnérable est-il atteignable :
| État | Points |
|---|---|
| REACHABLE | 30 |
| INCOMPLETE | 15 |
| UNKNOWN | 15 |
| NOT_REACHED | 5 |

**c) Points Exposure (0–30)** — conditions d'accès de l'endpoint :
| Accès | Points |
|---|---|
| PUBLIC_UNAUTHENTICATED | 30 |
| AUTHENTICATED / ROLE_RESTRICTED / SESSION_GUARDED | 20 |
| INTERNAL | 10 |
| UNKNOWN | 15 |

**Modificateurs (optionnels) :**
- **EPSS** (probabilité d'exploitation) ≥ 50 % → **+10** (plafonné à 100).
- **CISA KEV** (faille activement exploitée) → la priorité ne descend jamais sous
  **HIGH**, même si le score la minorait.

### 6.2 La priorité
Déduite du score :
| Score | Priorité |
|---|---|
| ≥ 80 | CRITICAL |
| 60 – 79 | HIGH |
| 35 – 59 | MEDIUM |
| < 35 | LOW |

> **Exemple complet** — Text4Shell : CVSS 9.5 (40) + REACHABLE (30) + endpoint
> public (30) = **100/100 → CRITICAL**. Log4Shell : CVSS 9.5 (40) + INCOMPLETE
> (15) + session (20) = **75/100 → HIGH**. Même sévérité CVSS, priorité différente
> grâce au contexte.

### 6.3 Les 4 états d'atteignabilité
- **REACHABLE** : un chemin d'appels a été trouvé des endpoints jusqu'à la méthode
  vulnérable.
- **INCOMPLETE** : la méthode est atteinte mais son déclenchement est **dynamique**
  (ex. Log4Shell via JNDI) → l'analyse statique ne peut pas l'affirmer.
- **NOT_REACHED** : aucun chemin trouvé **et** l'application n'appelle pas ce
  composant. ⚠️ **Ce n'est pas une preuve d'innocuité** (l'analyse statique rate
  les appels réflexifs/dynamiques).
- **UNKNOWN** : composant appelé mais méthode vulnérable non cataloguée → on ne sait
  pas. (La roadmap exige cette nuance : « informations insuffisantes ».)

### 6.4 Les niveaux d'exposition
Croisement atteignabilité × contrôle d'accès :
| Reachability | Accès | Exposition |
|---|---|---|
| REACHABLE | public | **ÉLEVÉE** |
| REACHABLE | session/auth | MOYENNE |
| INCOMPLETE | public | MOYENNE |
| NOT_REACHED | — | FAIBLE |
| autres | — | INDÉTERMINÉE |

### 6.5 Les KPI et la jauge du dashboard
- **Composants** : nombre de dépendances dans la SBOM.
- **Vulnérabilités (CVE)** : nombre de CVE distinctes détectées.
- **Endpoints** : nombre de points d'entrée HTTP extraits.
- **Méthodes atteignables** : nombre de CVE en état REACHABLE.
- **Priorité CRITICAL** / **Alertes ouvertes** : compteurs directs.
- **Jauge « Couverture d'analyse »** : part des verdicts d'atteignabilité qui ne
  sont pas UNKNOWN = `(total − UNKNOWN) / total × 100`. Indique quelle fraction de
  l'analyse a abouti à une conclusion exploitable.

---

## 7. Comment les alertes sont générées

### 7.1 La clé de déduplication
Chaque alerte a une **clé stable** : `PURL_du_composant :: CVE`. Réanalyser la même
SBOM **ne recrée pas** d'alerte et **ne renotifie pas** (exigence d'idempotence).

### 7.2 Le cycle de vie
À partir des **scores de risque** (seuil par défaut : priorité ≥ **HIGH**) :
| Situation | Action | Notifie ? |
|---|---|---|
| Nouvelle faille | créer l'alerte (statut **NEW**) | ✅ |
| Faille déjà connue, inchangée | mise à jour silencieuse | ❌ |
| Score en **hausse** | mettre à jour (escalade) | ✅ |
| Faille corrigée / retombée sous le seuil | **RESOLVED** | ✅ |
| Faille réapparue | **REOPENED** | ✅ |

On ne notifie donc **que sur un changement réel** → pas de spam.

### 7.3 Les canaux de notification
Réglés par `NOTIFY_CHANNEL` dans le `.env` :
- `console` (défaut) — affichage terminal.
- `email` — SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`,
  `ALERT_FROM`, `ALERT_TO`). Gmail : mot de passe d'application (2FA requise).
- `slack` — `SLACK_WEBHOOK_URL`.
Tester : `python scripts/test_notify.py`.

### 7.4 L'alerte post-déploiement (le cœur de la surveillance)
Quand la **surveillance** (re-scan) détecte une CVE qui **n'existait pas au
build**, l'alerte est marquée **`post_deployment = true`** et notifiée avec le
préfixe *POST-DÉPLOIEMENT*. C'est le scénario : « une dépendance déjà déployée
devient vulnérable parce qu'une nouvelle CVE est publiée, sans aucun changement de
code ». Chaque passage de surveillance est journalisé dans `monitoring_runs`.

---

## 8. La surveillance continue

`monitoring_service.rescan_all()` : pour chaque SBOM enregistrée → ré-interroge
OSV (nouveaux avis) → recalcule le risque → met à jour les alertes
(`post_deployment=True`) → journalise le passage. La **reachability/exposition ne
sont pas recalculées** (le code n'a pas changé ; seule la connaissance des
vulnérabilités évolue).

Déclenchement :
- `python scripts/monitor.py --once` — un passage (idéal pour une **tâche
  planifiée Windows** ou un **cron**).
- `python scripts/monitor.py --hours 24` — démon interne (nécessite APScheduler).
- En boucle cmd (`:loop … timeout /t 900 … goto loop`) pour du quasi temps réel.

---

## 9. La base de données (10 tables)

| Table | Contenu |
|---|---|
| `applications` | Application cible (group, nom, version, dépôt). |
| `sboms` | Une SBOM importée (format, version de spec, hash, nb composants/arêtes). Versionnée par hash. |
| `components` | Composants d'une SBOM (nom, version, PURL, scope, `app_reachable`). |
| `dependencies` | Arêtes du graphe de dépendances (ref → dependsOn). |
| `vulnerabilities` | Observations CVE↔composant, **une par source** (OSV/NVD/Trivy/DC). |
| `reachability_results` | Résultat d'atteignabilité par CVE (état, sink, chemin d'appels). |
| `endpoints` | Points d'entrée HTTP (méthode, chemin, handler, contrôle d'accès). |
| `risk_scores` | Score /100 + priorité + détail (points CVSS/reach/expo). |
| `alerts` | Alertes (clé de dédup, statut, `post_deployment`, nb de vues). |
| `monitoring_runs` | Journal des passages de surveillance. |

Tout est relié par `sbom_id`, `component_id` et le **PURL**.

---

## 10. L'API (principaux endpoints)

| Méthode & route | Rôle |
|---|---|
| `GET /dashboard` | Le tableau de bord web. |
| `GET /api/sboms` | Liste des SBOM. |
| `GET /api/sboms/{id}/summary` | KPI agrégés. |
| `POST /api/sbom/ingest` | Importer une SBOM (upload). |
| `GET /api/sboms/{id}/components` | Composants. |
| `POST /api/sboms/{id}/scan/osv` | Détection OSV. |
| `POST /api/sboms/{id}/scan/scanners` | Ingestion Trivy / Dependency-Check. |
| `GET /api/sboms/{id}/vulnerabilities` | Vulnérabilités. |
| `GET /api/sboms/{id}/reachability` | Résultats d'atteignabilité. |
| `GET /api/sboms/{id}/endpoints` | Endpoints. |
| `GET /api/sboms/{id}/exposure` | Croisement exposition × atteignabilité. |
| `POST /api/sboms/{id}/risk/score` · `GET …/risk` | Calcul / classement du risque. |
| `GET /api/sboms/{id}/alerts` · `POST …/alerts/sync` | Alertes. |
| `GET /api/monitoring` · `POST /api/monitoring/run` | Surveillance. |

Docs interactives : `http://localhost:8000/docs`.

---

## 11. Le dashboard (vues)

- **Vue d'ensemble** : KPI + donut atteignabilité + barres priorité + jauge
  couverture + Top risques.
- **Classement du risque** : tableau filtrable (CRITICAL/HIGH/…) avec composant,
  atteignabilité, accès, justification.
- **Exposition** : croisement niveau × endpoint.
- **Alertes** : statut, priorité, composant, tag **POST-DÉPLOIEMENT**.
- **Surveillance** : détections post-déploiement + journal des passages.
Barre de recherche (filtre CVE/composant), cloche (compteur d'alertes), sélecteur
de SBOM.

---

## 12. Lancer le projet (cmd.exe)

```bat
cd /d C:\Users\alaou\Downloads\vulnshop\vulnshop\security-framework
python -m venv .venv
call .venv\Scripts\activate.bat
pip install -r requirements.txt

set "JAVA_HOME=C:\Program Files\Java\jdk-25"
set "PATH=%JAVA_HOME%\bin;%PATH%"
del framework.db 2>nul

REM (une fois) email : copy .env.example .env  &  notepad .env  &  python scripts\test_notify.py

python scripts\run_pipeline.py --bom ..\target\bom.json --jar ..\target\vulnshop-1.0.0.jar --controllers ..\src\main\java\com\vulnshop\controller --osv --fail-on CRITICAL --notify
python scripts\monitor.py --once
uvicorn app.main:app --reload
REM  →  http://localhost:8000/dashboard
```

---

## 13. Choix, limites et évolutions

- **Atteignabilité via `javap`** (analyse de type CHA, lecture du bytecode) :
  vérifiable sans dépendance externe. Évolution « précision supérieure » prévue :
  **SootUp / WALA** (meilleure résolution du dispatch virtuel), branchable sans
  changer le reste (même modèle `ReachabilityResult`).
- **Catalogue de méthodes vulnérables** : à enrichir pour réduire les UNKNOWN sur
  les dépendances appelées mais non cataloguées.
- **EPSS / CISA KEV** : prévus comme modificateurs ; à brancher sur un flux réel.
- **Deux observations de scanners conservées** (jamais fusionnées) : la priorisation
  décide comment les combiner.
- **Prudence méthodologique** : NOT_REACHED n'est pas une preuve d'innocuité ; un
  endpoint public ne prouve pas que la donnée atteint la méthode vulnérable. Les
  états nuancés et les niveaux d'exposition reflètent cette prudence.

---

*Document généré pour le PFE. Reste la Phase 8 (métriques d'évaluation
expérimentale : taux de détection, précision reachability, faux positifs, délai de
détection des nouvelles CVE, avant/après `fixed`).*
