# security-framework

Backend du PFE : **framework d'analyse et de priorisation des vulnérabilités des
dépendances logicielles** (SBOM · Reachability · Exposure). Application cible
analysée : **VulnShop** (dossier voisin dans le monorepo).

Stack : **Python 3.10+ / FastAPI / SQLAlchemy 2 / MySQL 8** (SQLite en repli pour
le POC local).

## État : Phases 2 & 3 ✅

**Phase 2 — Génération & gestion de la SBOM** : import + parsing CycloneDX,
stockage versionné.

| Élément | Emplacement |
|---|---|
| Parser CycloneDX (1.4/1.5/1.6) | `app/modules/sbom/cyclonedx_parser.py` |
| Normalisation PURL (clé de corrélation) | `app/modules/sbom/purl.py` |
| Persistance + versionnement | `app/modules/sbom/sbom_service.py` |
| CLI d'import | `scripts/ingest_sbom.py` |

**Phase 3 — Détection & enrichissement des vulnérabilités** : OSV + NVD, parsers
de scanners, corrélation par PURL.

| Élément | Emplacement |
|---|---|
| Modèle commun de vulnérabilité | `app/modules/vulnerability/schemas.py` |
| Client OSV (query par PURL+version) | `app/modules/vulnerability/osv_client.py` |
| Client NVD (enrichissement CVSS) | `app/modules/vulnerability/nvd_client.py` |
| Parsers Trivy / Dependency-Check (JSON) | `app/modules/scanners/` |
| Corrélation CVE↔composant par PURL | `app/modules/vulnerability/correlation.py` |
| Orchestration + persistance | `app/modules/vulnerability/vulnerability_service.py` |
| CLI de détection | `scripts/scan_vulnerabilities.py` |

**Phase 4 — Atteignabilité (Reachability)** : graphe d'appels depuis le bytecode
(`javap`), recherche de chemins endpoint → méthode vulnérable, états nuancés.

| Élément | Emplacement |
|---|---|
| Catalogue des méthodes vulnérables (sinks) | `app/modules/reachability/vulnerable_methods.py` |
| Graphe d'appels (javap, dossier de classes ou JAR) | `app/modules/reachability/call_graph.py` |
| Analyse (BFS, états REACHABLE/NOT_REACHED/UNKNOWN/INCOMPLETE) | `app/modules/reachability/analyzer.py` |
| Service + persistance | `app/modules/reachability/reachability_service.py` |
| CLI | `scripts/analyze_reachability.py` |

**Phase 5 — Exposition (Exposure)** : endpoints Spring + contrôle d'accès, croisés
avec l'atteignabilité.

| Élément | Emplacement |
|---|---|
| Extraction des endpoints (`@*Mapping`) | `app/modules/exposure/endpoint_analyzer.py` |
| Qualification du contrôle d'accès | `app/modules/exposure/security_analyzer.py` |
| Croisement exposition × atteignabilité | `app/modules/exposure/exposure_service.py` |
| CLI | `scripts/analyze_exposure.py` |

**Phase 6 — Priorisation du risque (Risk Engine)** : score /100 combinant
CVSS + atteignabilité + exposition, avec EPSS et CISA KEV en modificateurs.

| Élément | Emplacement |
|---|---|
| Barème et calcul du score/priorité | `app/modules/risk/risk_engine.py` |
| Agrégation (vulns + reach + expo) + persistance | `app/modules/risk/risk_service.py` |
| CLI | `scripts/score_risk.py` |

Barème (à calibrer) : CVSS 0-40, Reachability 0-30, Exposure 0-30 ; seuils
≥80 CRITICAL, ≥60 HIGH, ≥35 MEDIUM, sinon LOW. Règle de garde : une CVE du
catalogue **CISA KEV** ne descend jamais sous HIGH.

**Phase 7 — CI/CD, surveillance continue & alertes.**

| Élément | Emplacement |
|---|---|
| Alertes : cycle de vie (NEW/RESOLVED/REOPENED), dédup, anti-renotif | `app/modules/alerts/alert_service.py` |
| Notifications (console par défaut, Email/Slack en option) | `app/modules/alerts/notifications.py` |
| Surveillance continue (ré-scan OSV périodique) | `app/modules/monitoring/monitoring_service.py` |
| Planificateur APScheduler | `app/modules/monitoring/scheduler.py` |
| Pipeline + décision CI (SUCCESS/WARNING/FAILURE) | `scripts/run_pipeline.py` |
| Workflow GitHub Actions | `../.github/workflows/devsecops.yml` |

Base de données : `applications, sboms, components, dependencies, vulnerabilities,
reachability_results, endpoints, risk_scores, alerts` (`app/db/models.py`). API
FastAPI : `app/main.py`. Tests : `tests/` (**28 tests**).

## Installation

```bash
cd security-framework
python -m venv .venv && source .venv/bin/activate   # Windows : .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # adapte DATABASE_URL (MySQL ou SQLite)
```

## Utilisation

```bash
# Parser une SBOM (aucune base requise)
python scripts/ingest_sbom.py ../vulnshop/reports/bom.json

# Parser + persister
python scripts/ingest_sbom.py ../vulnshop/reports/bom.json --persist

# API + Dashboard web
uvicorn app.main:app --reload          # http://localhost:8000/docs
# Tableau de bord : http://localhost:8000/dashboard
#   KPI, risque par priorité, atteignabilité, classement du risque,
#   exposition × atteignabilité, alertes — sans dépendance front (tout en local).
# POST /api/sbom/ingest  (upload bom.json) · GET /api/applications · GET /api/sboms/{id}/components

# Tests
pytest -q
```

### Détection des vulnérabilités (Phase 3)
```bash
# OSV (appel réseau réel) sur une SBOM, import compris :
python scripts/scan_vulnerabilities.py --bom ../target/bom.json --osv

# Ingestion de rapports de scanners déjà générés (JSON) :
python scripts/scan_vulnerabilities.py --sbom-id <ID> \
    --trivy ../reports/trivy.json \
    --dependency-check ../reports/dependency-check-report.json
```
Pour obtenir les rapports JSON des scanners :
```bash
trivy fs --scanners vuln --format json -o reports/trivy.json ../target/vulnshop-1.0.0.jar
# Dependency-Check : ajouter --format JSON (clé NVD_API_KEY requise)
```
Endpoints API : `POST /api/sboms/{id}/scan/osv`, `POST /api/sboms/{id}/scan/scanners`
(upload trivy/dependency_check), `GET /api/sboms/{id}/vulnerabilities`.

### Atteignabilité (Phase 4) — nécessite `javap` (JDK)
```bash
# sur les classes compilées ou le JAR packagé
python scripts/analyze_reachability.py --bom ../target/bom.json --classes ../target/classes
python scripts/analyze_reachability.py --sbom-id <ID> --jar ../target/vulnshop-1.0.0.jar
```
États : `REACHABLE` (chemin trouvé) · `NOT_REACHED` (aucun chemin — ≠ preuve
d'innocuité) · `UNKNOWN` · `INCOMPLETE` (sink dynamique, ex. Log4Shell).

### Exposition (Phase 5)
```bash
python scripts/analyze_exposure.py --sbom-id <ID> \
    --controllers ../src/main/java/com/vulnshop/controller
```
API : `GET /api/sboms/{id}/reachability`, `GET /api/sboms/{id}/endpoints`,
`GET /api/sboms/{id}/exposure` (croisement trié du plus exposé au moins exposé).

### Priorisation du risque (Phase 6) — après les Phases 3, 4, 5
```bash
python scripts/score_risk.py --bom ../target/bom.json
```
Affiche le classement score/100 + priorité. API : `POST /api/sboms/{id}/risk/score`
(recalcule), `GET /api/sboms/{id}/risk` (classement trié).

### Pipeline CI/CD, alertes & surveillance (Phase 7)
```bash
# Pipeline complet + décision de blocage (échoue si CRITICAL) — utilisé en CI
python scripts/run_pipeline.py --bom ../target/bom.json \
    --jar ../target/vulnshop-1.0.0.jar \
    --controllers ../src/main/java/com/vulnshop/controller \
    --osv --fail-on CRITICAL --notify

# Surveillance continue (détecte les CVE publiées après le build)
python scripts/monitor.py --hours 24     # planificateur
python scripts/monitor.py --once         # un seul passage (cron/CI/démo)
```
Les CVE apparues sur une SBOM déjà enregistrée sont marquées **post-déploiement**
et notifiées (`alerts.post_deployment`), et chaque passage est journalisé
(`monitoring_runs`). API : `GET /api/monitoring`, `POST /api/monitoring/run`.
Dashboard : onglet **Surveillance** (détections post-déploiement + journal).
Notifications : `NOTIFY_CHANNEL=console` (défaut) · `email` (SMTP_*) · `slack`
(`SLACK_WEBHOOK_URL`). API : `POST /api/sboms/{id}/alerts/sync`,
`GET /api/sboms/{id}/alerts`. CI : `.github/workflows/devsecops.yml` (à la racine
du dépôt) build l'appli, génère la SBOM et lance `run_pipeline.py`.

### Base MySQL (service du docker-compose de VulnShop)
```bash
# dans ../vulnshop : docker compose up -d mysql   (expose 3307)
# puis, créer la base 'framework' et pointer DATABASE_URL dessus :
# DATABASE_URL=mysql+pymysql://root:root@127.0.0.1:3307/framework
```

## Limite connue sur la SBOM actuelle
`../vulnshop/reports/bom.json` a été produite par un script maison et **ne contient
pas le graphe de dépendances** (`dependencies: []`). L'inventaire des 79 composants
est exploitable, mais la **Phase 4 (Reachability)** nécessitera une SBOM générée par
le **plugin CycloneDX officiel** (déjà présent dans le `pom.xml` de VulnShop) :

```bash
cd ../vulnshop
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom   # -> target/bom.json (avec dependencies)
```

## Note sur la Phase 4 (atteignabilité)
Le prototype construit le graphe d'appels via **`javap`** (lecture du bytecode,
analyse de type CHA simplifiée) — vérifiable sans dépendance externe et éprouvé
sur le JAR réel de VulnShop. La roadmap cite **SootUp / WALA** comme évolution
« précision supérieure » (résolution fine du dispatch virtuel) : intégrables
ensuite sans changer le reste du pipeline (même modèle `ReachabilityResult`).

## Suite (roadmap)
Phase 8 — tests, métriques et évaluation expérimentale (taux de détection,
précision reachability, faux positifs, MTTD des nouvelles CVE, avant/après `fixed`).
Évolution optionnelle : call graph SootUp/WALA ; flux EPSS/CISA KEV réel dans le
Risk Engine ; notifications Email/Slack en production.
