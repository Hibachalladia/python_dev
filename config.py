"""
Configuration centrale du système IDPS
Contient tous les paramètres de configuration pour la détection et la prévention d'intrusions
"""

import os
from typing import List

# ==================== CONFIGURATION RÉSEAU ====================

# Interface réseau à surveiller (None = toutes les interfaces)
NETWORK_INTERFACE: str = None  # Ex: "eth0" pour Linux, "Wi-Fi" pour Windows

# Ports à surveiller en priorité
PORTS_TO_MONITOR: List[int] = [
    20,    # FTP Data
    21,    # FTP Control
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    110,   # POP3
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    8080,  # HTTP Alternate
    8443,  # HTTPS Alternate
]

# Timeout pour les opérations réseau (secondes)
NETWORK_TIMEOUT: int = 5

# Taille maximale du buffer de paquets
PACKET_BUFFER_SIZE: int = 1000

# ==================== SEUILS DE DÉTECTION ====================

# SYN Flood Detection
SYN_FLOOD_THRESHOLD: int = 100  # Nombre de paquets SYN par IP en TIME_WINDOW
SYN_FLOOD_TIME_WINDOW: int = 10  # Fenêtre de temps en secondes

# Port Scan Detection
PORT_SCAN_THRESHOLD: int = 20  # Nombre de ports différents accédés
PORT_SCAN_TIME_WINDOW: int = 5  # Fenêtre de temps en secondes

# UDP Flood Detection
UDP_FLOOD_THRESHOLD: int = 200  # Nombre de paquets UDP par IP en TIME_WINDOW
UDP_FLOOD_TIME_WINDOW: int = 10  # Fenêtre de temps en secondes

# ARP Spoofing Detection
ARP_CACHE_TIMEOUT: int = 300  # Durée de vie du cache ARP (secondes)
ARP_DUPLICATE_THRESHOLD: int = 3  # Nombre de duplications avant alerte

# Seuil général de paquets suspects
SUSPICIOUS_PACKET_THRESHOLD: int = 50

# ==================== CONFIGURATION MACHINE LEARNING ====================

# Chemin du modèle ML
MODEL_FILE: str = "ml_model.pkl"

# Features utilisées pour la classification ML
ML_FEATURES: List[str] = [
    "packets_per_second",
    "unique_ports_accessed",
    "syn_count",
    "ack_count",
    "fin_count",
    "rst_count",
    "avg_packet_size",
    "protocol_tcp",
    "protocol_udp",
    "protocol_arp",
]

# Nombre de features
NUM_FEATURES: int = len(ML_FEATURES)

# Classes de classification
ATTACK_CLASSES: dict = {
    0: "Normal",
    1: "SYN_Flood",
    2: "Port_Scan",
    3: "ARP_Spoof",
    4: "UDP_Flood",
}

# Seuil de confiance pour la prédiction ML (0-1)
ML_CONFIDENCE_THRESHOLD: float = 0.7

# Taille du dataset d'entraînement
TRAINING_DATASET_SIZE: int = 10000

# Ratio train/test
TRAIN_TEST_SPLIT: float = 0.8

# ==================== CHEMINS DES FICHIERS ====================

# Répertoire de base du projet
BASE_DIR: str = os.path.dirname(os.path.abspath(__file__))

# Répertoire des logs
LOG_DIR: str = os.path.join(BASE_DIR, "logs")

# Fichier de log principal
LOG_FILE: str = os.path.join(LOG_DIR, "idps.log")

# Fichier de log des attaques
ATTACK_LOG_FILE: str = os.path.join(LOG_DIR, "attacks.log")

# Fichier de log des blocages
BLOCK_LOG_FILE: str = os.path.join(LOG_DIR, "blocked_ips.log")

# Fichier de la blacklist
BLACKLIST_FILE: str = os.path.join(BASE_DIR, "blacklist.json")

# Fichier de la base de données
DATABASE_FILE: str = os.path.join(BASE_DIR, "idps.db")

# Répertoire des modèles ML
MODEL_DIR: str = os.path.join(BASE_DIR, "models")

# Chemin complet du modèle ML
MODEL_PATH: str = os.path.join(MODEL_DIR, MODEL_FILE)

# Répertoire des rapports
REPORT_DIR: str = os.path.join(BASE_DIR, "reports")

# ==================== CONFIGURATION DU LOGGING ====================

# Niveau de log (DEBUG, INFO, WARNING, ERROR, CRITICAL)
LOG_LEVEL: str = "INFO"

# Format des logs
LOG_FORMAT: str = "[%(asctime)s] [%(levelname)s] [%(ip)s] [%(attack_type)s] - %(message)s"

# Format de la date dans les logs
LOG_DATE_FORMAT: str = "%Y-%m-%d %H:%M:%S"

# Taille maximale d'un fichier de log (bytes) avant rotation
LOG_MAX_SIZE: int = 10 * 1024 * 1024  # 10 MB

# Nombre de fichiers de backup pour la rotation
LOG_BACKUP_COUNT: int = 5

# ==================== CONFIGURATION DE LA PRÉVENTION ====================

# Durée de blocage par défaut (secondes) - None = permanent
DEFAULT_BLOCK_DURATION: int = 3600  # 1 heure

# Blocage permanent pour certains types d'attaques
PERMANENT_BLOCK_ATTACKS: List[str] = [
    "SYN_Flood",
    "Port_Scan",
]

# Whitelist d'IP (ne jamais bloquer)
IP_WHITELIST: List[str] = [
    # "127.0.0.1",  # Commenté pour permettre les tests de blocage
    "::1",
    # Ajoutez vos IP de confiance ici
]

# Intervalle de vérification pour déblocage automatique (secondes)
AUTO_UNBLOCK_CHECK_INTERVAL: int = 60

# ==================== CONFIGURATION DE L'INTERFACE GRAPHIQUE ====================

# Titre de la fenêtre
GUI_TITLE: str = "IDPS - Intrusion Detection & Prevention System"

# Dimensions de la fenêtre
GUI_WIDTH: int = 1200
GUI_HEIGHT: int = 800

# Nombre maximum de lignes dans le tableau de trafic
GUI_MAX_TRAFFIC_ROWS: int = 1000

# Nombre maximum d'alertes affichées
GUI_MAX_ALERTS: int = 100

# Intervalle de rafraîchissement de l'interface (ms)
GUI_REFRESH_INTERVAL: int = 100

# Couleurs pour les alertes
ALERT_COLORS: dict = {
    "INFO": "#28a745",      # Vert
    "WARNING": "#ffc107",   # Jaune
    "CRITICAL": "#dc3545",  # Rouge
}

# ==================== CONFIGURATION EMAIL (OPTIONNEL) ====================

# Activer les alertes email
EMAIL_ALERTS_ENABLED: bool = False

# Configuration SMTP
SMTP_SERVER: str = "smtp.gmail.com"
SMTP_PORT: int = 587
SMTP_USERNAME: str = ""
SMTP_PASSWORD: str = ""
SMTP_FROM: str = ""
SMTP_TO: List[str] = []

# ==================== CONFIGURATION SYSTÈME ====================

# Système d'exploitation (auto-détecté)
import platform
OS_TYPE: str = platform.system()  # "Windows", "Linux", "Darwin"

# Commandes firewall selon l'OS
if OS_TYPE == "Linux":
    FIREWALL_BLOCK_CMD: str = "iptables -A INPUT -s {ip} -j DROP"
    FIREWALL_UNBLOCK_CMD: str = "iptables -D INPUT -s {ip} -j DROP"
elif OS_TYPE == "Windows":
    FIREWALL_BLOCK_CMD: str = 'netsh advfirewall firewall add rule name="IDPS_Block_{ip}" dir=in action=block remoteip={ip}'
    FIREWALL_UNBLOCK_CMD: str = 'netsh advfirewall firewall delete rule name="IDPS_Block_{ip}"'
else:
    FIREWALL_BLOCK_CMD: str = None
    FIREWALL_UNBLOCK_CMD: str = None

# Privilèges administrateur requis
REQUIRES_ADMIN: bool = True

# ==================== CONSTANTES DU SYSTÈME ====================

# Version du système
VERSION: str = "1.0.0"

# Mode debug
DEBUG_MODE: bool = False

# Activer la capture de paquets
ENABLE_PACKET_CAPTURE: bool = True

# Activer la détection ML
ENABLE_ML_DETECTION: bool = True

# Activer le blocage automatique
# Désactivé pour éviter les erreurs de privilèges - Les attaques seront détectées mais pas bloquées
ENABLE_AUTO_BLOCK: bool = False

# Activer la base de données
ENABLE_DATABASE: bool = True

# ==================== FONCTIONS UTILITAIRES ====================

def create_directories() -> None:
    """
    Crée les répertoires nécessaires s'ils n'existent pas
    """
    directories = [LOG_DIR, MODEL_DIR, REPORT_DIR]
    for directory in directories:
        if not os.path.exists(directory):
            os.makedirs(directory)
            print(f"[CONFIG] Répertoire créé: {directory}")


def validate_config() -> bool:
    """
    Valide la configuration
    
    Returns:
        bool: True si la configuration est valide, False sinon
    """
    errors = []
    
    # Vérifier les seuils
    if SYN_FLOOD_THRESHOLD <= 0:
        errors.append("SYN_FLOOD_THRESHOLD doit être > 0")
    
    if PORT_SCAN_THRESHOLD <= 0:
        errors.append("PORT_SCAN_THRESHOLD doit être > 0")
    
    if UDP_FLOOD_THRESHOLD <= 0:
        errors.append("UDP_FLOOD_THRESHOLD doit être > 0")
    
    # Vérifier les chemins
    if not os.path.isabs(BASE_DIR):
        errors.append("BASE_DIR doit être un chemin absolu")
    
    # Vérifier la configuration ML
    if ML_CONFIDENCE_THRESHOLD < 0 or ML_CONFIDENCE_THRESHOLD > 1:
        errors.append("ML_CONFIDENCE_THRESHOLD doit être entre 0 et 1")
    
    # Vérifier les commandes firewall
    if ENABLE_AUTO_BLOCK and not FIREWALL_BLOCK_CMD:
        errors.append(f"Commandes firewall non configurées pour {OS_TYPE}")
    
    if errors:
        print("[CONFIG] Erreurs de configuration:")
        for error in errors:
            print(f"  - {error}")
        return False
    
    return True


# Initialisation automatique
if __name__ != "__main__":
    create_directories()
    if not validate_config():
        print("[CONFIG] ATTENTION: Configuration invalide détectée!")
