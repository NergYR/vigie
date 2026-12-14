# Vigie — veille vulnérabilités en temps réel

[English](README.md)

Vigie affiche **sur un seul écran** les nouvelles vulnérabilités critiques des éditeurs et
constructeurs, croisées avec **votre** périmètre. Pensé pour l'écran d'une hotline cyber,
d'un SOC/CERT… ou de chez vous.

![Mur](docs/img/wall.png)

## Ce que ça fait

- **20+ sources publiques pré-configurées** : NVD, CISA KEV, ENISA EUVD, GitHub
  Advisories, CERT-FR (alertes et avis), CERT-EU, CISA, ZDI, Microsoft, Cisco, Fortinet,
  Palo Alto, Kubernetes, GitLab, Chrome, Docker, Ubuntu, Debian, Siemens,
  BleepingComputer… Chaque source se modifie ou se désactive en deux lignes de YAML.
- **Scraping de n'importe quel site** : billet de blog d'un constructeur, page PSIRT sans
  flux RSS (sélecteurs CSS), API JSON propriétaire (chemins pointés). Lecture de
  l'article complet pour extraire CVE, CVSS, sévérité et mentions « exploitée ».
- **Fusion multi-sources** : une CVE vue sur le blog Docker, puis dans NVD, puis dans le
  KEV = **une seule fiche**, avec la chronologie de qui l'a signalée en premier et
  **l'avance** prise sur la publication officielle.
- **Votre périmètre** : déclarez vos produits (éditeur/produit, CPE, paquet, purl,
  mots-clés) ou **importez un SBOM** (CycloneDX / SPDX). Les plages de versions sont
  vérifiées.
- **Score de priorité 0-100 explicable** : CVSS, EPSS, KEV, exploitation, périmètre
  (pondéré par la criticité de l'actif) et fraîcheur.
- **Escalades** : une CVE qui entre au KEV, devient exploitée ou touche votre SBOM
  remonte en tête et déclenche les alertes.
- **Mode mur / TV** (`/wall`) : compteurs géants, tuiles périmètre qui clignotent en
  alerte, listes qui défilent, bandeau, flash plein écran (et son optionnel) en direct.
- **Notifications** : Slack, Teams, Discord, Mattermost, ntfy, Gotify, webhook (SOAR),
  chacune avec son filtre, regroupées en résumés.
- **Personnalisable à fond** : titre, logo, couleurs, CSS, thèmes, widgets du mur,
  vues, langue, pondérations, sources… configuration **rechargée à chaud**.
- **Durable et léger** : Go, binaire statique unique (~17 Mo d'image, ~25 Mo de RAM au repos),
  SQLite embarqué avec recherche plein texte. Ni Python, ni base externe, ni build front.

## Démarrage

```bash
docker run --rm -p 8080:8080 ghcr.io/nergyr/vigie demo      # données fictives
```

```bash
helm install vigie oci://ghcr.io/nergyr/charts/vigie -n vigie --create-namespace
```

Exemple : savoir si **EndoriumFort** est touché par une vulnérabilité Docker :

```yaml
assets:
  - name: EndoriumFort
    criticality: critical
    components:
      - {vendor: docker, product: docker}
      - {product: openssl, version: "3.0.13"}
notifiers:
  - name: astreinte
    type: ntfy
    url: https://ntfy.sh/mon-topic-secret
    filter: {matchedOnly: true, minSeverity: high}
ui:
  title: Hotline Cyber
  language: fr
```

Documentation complète (en anglais) : [configuration](docs/configuration.md),
[sources & scraping](docs/sources.md), [Kubernetes](docs/deployment.md), [API](docs/api.md).
