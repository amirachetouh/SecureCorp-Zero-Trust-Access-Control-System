# 🔐 SecureCorp – Système de contrôle d'accès Zero-Trust

SecureCorp est un système de contrôle d'accès pour une entreprise manipulant des données sensibles (RH, Finance, IT et Opérations). Le projet a été développé avec **Node.js et Express** selon le principe Zero Trust : « ne jamais faire confiance, toujours vérifier ».

Il intègre une authentification inspirée de Kerberos, une autorisation RBAC + ABAC, une journalisation de sécurité et une simulation d'attaques. Par défaut, tout accès est **refusé**.

## ✨ Fonctionnalités principales

### 🎫 Authentification
- Connexion avec délivrance d'un TGT, puis d'un ticket de service.
- Authentificateur unique à chaque requête.
- Authentification mutuelle entre le client et le serveur.
- Tickets à durée de vie limitée.

### 🛂 Autorisation
- RBAC avec hiérarchie des rôles (Admin → Manager → Employee).
- Séparation des tâches statique et dynamique.
- ABAC selon le département, l'habilitation, la localisation et l'heure.
- Politiques externes au format JSON, rechargées à chaud.

### ⚔️ Simulation d'attaques
- Rejeu de requêtes (replay).
- Falsification de tickets.
- Élévation de privilèges.
- Accès non autorisé.

## 🛡️ Sécurité

- Chiffrement authentifié des tickets avec AES-256-GCM.
- Dérivation des clés à partir des mots de passe avec scrypt.
- Comparaison en temps constant.
- Verrouillage du compte après 5 échecs de connexion.
- Cache de nonces contre le rejeu.
- Liaison de l'authentificateur à la méthode et au chemin de la requête.
- Refus par défaut, y compris si le PDP est injoignable.
- Journaux JSON : `AUTH`, `AUTHZ`, `POLICY`, `SUSPICIOUS`.

## 🛠️ Technologies utilisées

| Technologie | Utilisation |
|---|---|
| Node.js 18+ | Environnement d'exécution |
| Express | API des trois services |
| Module `crypto` | Chiffrement et dérivation des clés |
| JSON | Politiques d'accès et utilisateurs de démonstration |
| `node:test` | Tests automatisés |
| Docker Compose | Déploiement des services |

## 🏗️ Architecture

| Composant | Rôle | Port |
|---|---|---|
| KDC (AS + TGS) | Vérifie les identifiants et délivre les tickets | 4001 |
| PDP | Évalue les politiques d'accès | 4002 |
| Serveur de ressources (PEP) | Valide les tickets et applique la décision | 4003 |

**Flux :** connexion → TGT → ticket de service → requête → décision `ALLOW` / `DENY`.

## 📜 Politiques d'accès

| Politique | Règle |
|---|---|
| P1 / P2 | Pas de ressources secrètes ou confidentielles depuis l'extérieur |
| P3 / P4 | Accès uniquement entre 08h00 et 18h00 |
| P5 | Accès limité aux ressources de son département |
| P6 | Habilitation au moins égale à la classification |
| P7 | Le créateur d'une ressource ne peut pas la supprimer |

## 📁 Architecture du projet

```
securecorp/
├── src/
│   ├── kdc.js            # Authentification et tickets
│   ├── pdp.js            # Point de décision
│   ├── resource.js       # Serveur de ressources
│   ├── policyEngine.js   # Moteur RBAC + ABAC
│   ├── client.js         # Client du protocole
│   ├── crypto.js         # Fonctions cryptographiques
│   ├── replay.js         # Protection anti-rejeu
│   ├── logger.js         # Journalisation
│   ├── config.js         # Configuration
│   └── index.js          # Lancement des services
├── policies/             # Politiques JSON
├── data/                 # Utilisateurs de démonstration
├── attacks/              # Simulation d'attaques
├── test/                 # Tests automatisés
├── docs/                 # Rapport technique
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## 🚀 Installation et exécution

### 1. Prérequis
- Node.js 18 ou plus.
- Docker (facultatif).

### 2. Cloner le projet
```bash
git clone https://github.com/amirachetouh/SecureCorp-Zero-Trust-Access-Control-System.git
```

### 3. Installer les dépendances
```bash
npm ci
```

### 4. Lancer les services
```bash
npm start
```
Ou avec Docker :
```bash
docker compose up --build
```

### 5. Tester
Arrêter d'abord les services (mêmes ports), puis :
```bash
npm test          # 20 tests automatisés
npm run attacks   # démonstration des attaques
```

## 📊 État du projet

- ✅ Authentification par tickets
- ✅ Autorisation RBAC + ABAC
- ✅ Journalisation de sécurité
- ✅ Simulation d'attaques
- ✅ Tests automatisés


## 👩‍💻 Auteur

**CHETOUH AMIRA NARIMENE**

Projet final réalisé dans le cadre d'un module de cybersécurité avancée.

⭐ Merci de consulter mon projet SecureCorp !
