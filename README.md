# IDPS - Intrusion Detection & Prevention System

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)

Un système complet de détection et de prévention d'intrusions (IDPS) développé en Python avec intelligence artificielle, interface graphique et support multi-plateforme.

## 🎯 Fonctionnalités

### Détection d'Intrusions
- **Détection par règles** : SYN Flood, Port Scan, ARP Spoofing, UDP Flood
- **Détection par IA** : Classification ML avec RandomForest
- **Analyse en temps réel** : Capture et analyse de paquets avec Scapy
- **Seuils configurables** : Personnalisation des paramètres de détection

### Prévention
- **Blocage automatique d'IP** : Intégration firewall Windows/Linux
- **Blacklist persistante** : Sauvegarde JSON avec gestion temporaire/permanente
- **Déblocage automatique** : Thread dédié pour les blocages temporaires
- **Whitelist** : Protection des IP de confiance

### Intelligence Artificielle
- **Modèle RandomForest** : Classification multi-classes
- **Features avancées** : 10 caractéristiques réseau
- **Entraînement facile** : Script dédié avec visualisations
- **Apprentissage incrémental** : Mise à jour du modèle

### Interface Graphique
- **Monitoring temps réel** : Tableau de trafic avec coloration
- **Alertes visuelles** : Système d'alertes avec niveaux de sévérité
- **Gestion blacklist** : Interface de blocage/déblocage manuel
- **Statistiques détaillées** : Tableaux de bord complets

### Stockage et Rapports
- **Base de données SQLite** : Historique complet
- **Export CSV** : Extraction de données
- **Logs rotatifs** : Journalisation complète
- **Rapports HTML/Text** : Génération automatique

## 📋 Prérequis

- **Python** : 3.8 ou supérieur
- **Système d'exploitation** : Windows 10/11 ou Linux (Ubuntu, Debian, etc.)
- **Privilèges** : Administrateur (Windows) ou root (Linux) pour le blocage d'IP
- **Mémoire** : Minimum 2 GB RAM
- **Espace disque** : 500 MB

## 🚀 Installation

### 1. Cloner ou télécharger le projet

```bash
cd /chemin/vers/projet
```

### 2. Installer les dépendances

```bash
pip install -r requirements.txt
```

### 3. Vérifier l'installation

```bash
python -c "import scapy, sklearn, numpy, pandas; print('✓ Toutes les dépendances sont installées')"
```

## 🎓 Entraînement du Modèle ML

Avant la première utilisation, entraînez le modèle ML :

```bash
python train_model.py
```

Ce script va :
- Générer un dataset synthétique de 10 000 échantillons
- Entraîner un modèle RandomForest
- Afficher les performances (accuracy, matrice de confusion)
- Sauvegarder le modèle dans `models/ml_model.pkl`
- Créer des visualisations dans `reports/`

**Résultats attendus** : Accuracy > 95%

## 🎮 Utilisation

### Lancement du système

**Windows (Administrateur)** :
```bash
# Clic droit sur PowerShell → "Exécuter en tant qu'administrateur"
python main.py
```

**Linux (root)** :
```bash
sudo python3 main.py
```

### Interface graphique

1. **Démarrer la surveillance** : Cliquez sur "▶ Démarrer la surveillance"
2. **Monitorer le trafic** : Onglet "Trafic Réseau"
3. **Voir les alertes** : Onglet "Alertes"
4. **Gérer les IP bloquées** : Onglet "IP Bloquées"
5. **Consulter les stats** : Onglet "Statistiques"

### Blocage manuel d'IP

1. Aller dans l'onglet "IP Bloquées"
2. Cliquer sur "Bloquer IP manuellement"
3. Entrer l'IP, la raison et la durée
4. Valider

### Export des logs

1. Cliquer sur "📄 Exporter les logs"
2. Choisir l'emplacement
3. Les logs sont exportés au format texte

## ⚙️ Configuration

Modifiez `config.py` pour personnaliser :

### Seuils de détection
```python
SYN_FLOOD_THRESHOLD = 100      # Nombre de paquets SYN
PORT_SCAN_THRESHOLD = 20       # Nombre de ports
UDP_FLOOD_THRESHOLD = 200      # Nombre de paquets UDP
```

### Ports surveillés
```python
PORTS_TO_MONITOR = [22, 80, 443, 3306, 8080]
```

### Blocage automatique
```python
ENABLE_AUTO_BLOCK = True
DEFAULT_BLOCK_DURATION = 3600  # 1 heure en secondes
PERMANENT_BLOCK_ATTACKS = ['SYN_Flood', 'Port_Scan']
```

### Whitelist
```python
IP_WHITELIST = [
    '127.0.0.1',
    '192.168.1.1',  # Votre routeur
]
```

### Alertes email (optionnel)
```python
EMAIL_ALERTS_ENABLED = True
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = "votre.email@gmail.com"
SMTP_PASSWORD = "votre_mot_de_passe"
SMTP_TO = ["admin@example.com"]
```

## 📁 Structure du Projet

```
projet/
├── config.py              # Configuration centrale
├── logger.py              # Système de logging
├── sniffing.py            # Capture de paquets
├── detection.py           # Détection par règles
├── ml_model.py            # Modèle ML
├── prevention.py          # Blocage d'IP
├── database.py            # Base de données
├── utils.py               # Fonctions utilitaires
├── gui.py                 # Interface graphique
├── main.py                # Point d'entrée
├── train_model.py         # Script d'entraînement ML
├── requirements.txt       # Dépendances
├── README.md              # Documentation
├── logs/                  # Fichiers de logs
│   ├── idps.log
│   ├── attacks.log
│   └── blocked_ips.log
├── models/                # Modèles ML
│   └── ml_model.pkl
├── reports/               # Rapports et visualisations
│   ├── confusion_matrix.png
│   └── feature_importance.png
├── blacklist.json         # Liste des IP bloquées
└── idps.db                # Base de données SQLite
```

## 🔍 Types d'Attaques Détectées

| Attaque | Méthode | Sévérité | Blocage par défaut |
|---------|---------|----------|-------------------|
| **SYN Flood** | Règles + ML | CRITIQUE | Permanent |
| **Port Scan** | Règles + ML | WARNING | Permanent |
| **ARP Spoofing** | Règles + ML | CRITIQUE | Temporaire |
| **UDP Flood** | Règles + ML | WARNING | Temporaire |

## 🧪 Tests

### Tester un module individuellement

```bash
# Tester le logger
python logger.py

# Tester le sniffer (nécessite privilèges admin)
python sniffing.py

# Tester la détection
python detection.py

# Tester le modèle ML
python ml_model.py

# Tester la prévention (nécessite privilèges admin)
python prevention.py

# Tester la base de données
python database.py

# Tester les utilitaires
python utils.py

# Tester la GUI
python gui.py
```

### Simuler des attaques (pour tests)

Utilisez les fonctions de test dans `detection.py` :
```bash
python detection.py
```

## 🐛 Dépannage

### Erreur : "Privilèges insuffisants"
**Solution** : Exécutez en tant qu'administrateur (Windows) ou avec sudo (Linux)

### Erreur : "Module 'scapy' not found"
**Solution** : `pip install scapy`

### Erreur : "Aucun modèle ML trouvé"
**Solution** : Exécutez `python train_model.py`

### Erreur : "Permission denied" sur iptables (Linux)
**Solution** : `sudo python3 main.py`

### L'interface ne se lance pas
**Solution** : Vérifiez que Tkinter est installé :
```bash
python -m tkinter
```

### Pas de paquets capturés
**Causes possibles** :
- Privilèges insuffisants
- Interface réseau incorrecte
- Firewall bloquant Scapy

**Solution** : Vérifiez `config.NETWORK_INTERFACE` et les privilèges

## 📊 Performances

- **Paquets/seconde** : ~1000 paquets (dépend du matériel)
- **Latence de détection** : < 100ms
- **Utilisation CPU** : 5-15% (en surveillance)
- **Utilisation RAM** : ~200 MB
- **Accuracy ML** : > 95% sur dataset synthétique

## 🔒 Sécurité

- ✅ Validation de toutes les entrées utilisateur
- ✅ Protection contre les injections
- ✅ Whitelist pour éviter l'auto-blocage
- ✅ Logs chiffrables (optionnel)
- ✅ Gestion sécurisée des privilèges

## 🤝 Contribution

Les contributions sont les bienvenues ! Pour contribuer :

1. Forkez le projet
2. Créez une branche (`git checkout -b feature/amelioration`)
3. Committez vos changements (`git commit -m 'Ajout fonctionnalité'`)
4. Pushez (`git push origin feature/amelioration`)
5. Ouvrez une Pull Request

## 📝 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

## 👨‍💻 Auteur

Développé dans le cadre d'un projet académique à TEK-UP.

## 🙏 Remerciements

- **Scapy** : Capture de paquets
- **Scikit-learn** : Machine Learning
- **Tkinter** : Interface graphique
- **SQLite** : Base de données

## 📞 Support

Pour toute question ou problème :
- Consultez la section [Dépannage](#-dépannage)
- Ouvrez une issue sur GitHub
- Consultez les logs dans `logs/idps.log`

---

**⚠️ Avertissement** : Cet outil est destiné à des fins éducatives et de recherche. Utilisez-le de manière responsable et uniquement sur des réseaux dont vous avez l'autorisation.

**Version** : 1.0.0  
**Dernière mise à jour** : 2024
#   p y t h o n _ d e v  
 